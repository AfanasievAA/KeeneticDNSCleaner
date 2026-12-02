#requires -Version 5.1
<#
.SYNOPSIS
    Keenetic DNS List Cleaner - checks and normalizes DNS-based routing lists
    (object-group fqdn) on KeeneticOS 5.1+ routers.

.DESCRIPTION
    The tool connects to a Keenetic router through the standard web-UI API
    (RCI / REST with /auth challenge-response authentication), downloads all
    user-defined domain name lists used by "DNS-based routes", validates and
    normalizes every entry (FQDN syntax, forbidden "*", protocol/path garbage,
    case-insensitive duplicates, redundancy against parent domains with
    public-suffix awareness, optional IP/CIDR containment), optionally verifies
    each domain through DNS (A/AAAA/NS records with configurable servers,
    timeout and attempts) and finally saves cleaned lists as UTF-8 text files
    "<list>_cleaned.txt" plus a detailed CSV report with per-entry reasons.
    Every removed entry is additionally written to "<list>_deleted.txt"
    (entry + removal reason per line) for manual analysis.

    The DNS verdict is three-valued: Alive (A/AAAA/NS record found), Dead
    (NXDOMAIN from every configured server) and Indeterminate (timeout,
    SERVFAIL, cancellation or mixed results). Indeterminate entries are kept
    and marked in the report; the optional "Aggressive dead-domain removal"
    switch removes them as well. Truncated (TC=1) UDP replies are retried
    over TCP, and every reply's question section (QNAME/QTYPE) is verified
    against the sent query to reject spoofed packets. HTTPS certificate
    relaxation is scoped to the router endpoint only and is logged as a
    warning.

    Lists are identified by their friendly name: KeeneticOS stores the name
    the user typed in the web UI as the object-group "Description" (the
    internal name is the auto-generated "domain-listN"). The friendly name is
    shown in the UI and used for the output files; the internal name is kept
    in the report and in the UI for exact mapping back to the router.

    The router configuration is never modified automatically: re-uploading the
    cleaned lists is a manual step performed in the KeeneticOS web UI (TZ 2.3.4).

.NOTES
  Author:        Andrew Afanasiev
  Contacts:      AfanasievAA@yandex.ru
                 https://github.com/AfanasievAA/KeeneticDnsCleaner

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1 -SelfTest
#>
param(
    # Run the headless self-test (no GUI, no router connection) and exit.
    [switch]$SelfTest
)

# =====================================================================
# Region: Constants and application-wide settings
# =====================================================================

$Script:AppName = 'Keenetic DNS List Cleaner'
$Script:AppVersion = '1.0.0'

# Project home page opened by the "About" button in the GUI.
$Script:ProjectUrl = 'https://github.com/AfanasievAA/KeeneticDnsCleaner'

# Default public DNS servers used to test domain resolvability (TZ 2.2.4).
$Script:DefaultDnsServers = @('8.8.8.8', '1.1.1.1')

# Mini public-suffix list with common two-level public suffixes (TZ 2.2.2).
# A public suffix (e.g. "co.uk") can never be the "parent" covering a
# registrable domain: for "domain.co.uk" the parent is "domain.co.uk",
# not "co.uk".
$Script:PublicSuffixRaw = @'
co.uk
org.uk
me.uk
ac.uk
gov.uk
net.uk
sch.uk
co.jp
or.jp
ne.jp
ac.jp
go.jp
co.in
net.in
org.in
firm.in
gen.in
com.au
net.au
org.au
edu.au
gov.au
id.au
com.br
net.br
org.br
gov.br
com.cn
net.cn
org.cn
gov.cn
edu.cn
com.tw
org.tw
net.tw
edu.tw
gov.tw
com.hk
org.hk
net.hk
edu.hk
gov.hk
co.kr
or.kr
ne.kr
go.kr
com.sg
org.sg
net.sg
edu.sg
gov.sg
com.my
org.my
net.my
edu.my
gov.my
co.id
or.id
net.id
web.id
co.th
or.th
in.th
ac.th
go.th
com.vn
net.vn
org.vn
edu.vn
co.nz
net.nz
org.nz
gov.nz
ac.nz
com.tr
net.tr
org.tr
gov.tr
com.ua
net.ua
org.ua
in.ua
com.ar
net.ar
org.ar
gov.ar
com.mx
org.mx
net.mx
com.pl
net.pl
org.pl
co.za
org.za
net.za
web.za
com.co
net.co
org.co
co.il
org.il
net.il
muni.il
ac.il
gov.il
'@

$Script:PublicSuffixSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($s in ($Script:PublicSuffixRaw -split "`r?`n")) {
    $s = $s.Trim()
    if ($s.Length -gt 0) { [void]$Script:PublicSuffixSet.Add($s) }
}

# =====================================================================
# Region: Logging (TZ 4.3: errors go to a log file and to the UI journal)
# =====================================================================

function Initialize-LogContext {
    # Configure where Write-Log sends its output. Each execution context
    # (GUI thread, orchestrator runspace, DNS worker, self-test) sets its own.
    param(
        $Queue,            # ConcurrentQueue[string] for UI journal, optional
        [bool]$Console,    # write to console (self-test mode)
        [string]$LogFile   # log file path, optional
    )
    $Script:LogCtx = @{
        Queue = $Queue
        Console = $Console
        LogFile = $LogFile
        Lock = [object]::new()
    }
}

function Write-Log {
    # Thread-safe log writer: UI journal queue, console and/or log file.
    param(
        [string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'DEBUG')][string]$Level = 'INFO'
    )
    $ctx = $Script:LogCtx
    if ($null -eq $ctx) { return }
    $line = ('[{0:HH:mm:ss}] [{1,-5}] {2}' -f (Get-Date), $Level, $Message)
    if ($null -ne $ctx.Queue) { [void]$ctx.Queue.Enqueue($line) }
    if ($ctx.Console) {
        $color = switch ($Level) {
            'ERROR' { 'Red' }
            'WARN' { 'Yellow' }
            'OK' { 'Green' }
            'DEBUG' { 'DarkGray' }
            default { 'Gray' }
        }
        Write-Host $line -ForegroundColor $color
    }
    if ($ctx.LogFile) {
        try {
            [System.Threading.Monitor]::Enter($ctx.Lock)
            [System.IO.File]::AppendAllText($ctx.LogFile, $line + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($true))
        } catch { } finally {
            [System.Threading.Monitor]::Exit($ctx.Lock)
        }
    }
}

# =====================================================================
# Region: Runspace preludes (worker runspaces need function definitions)
# =====================================================================

function Get-FunctionDefinitionText {
    # Returns the source text of a function so that it can be re-defined
    # inside background runspaces (which do not inherit the script scope).
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { throw ('Build-Prelude: function not found: ' + $Name) }
    return ('function {0} {{{1}}}' -f $Name, $cmd.Definition)
}

function Build-Prelude {
    # Builds one text block that re-creates the required functions inside
    # a background runspace, plus the module constants it depends on.
    param([string[]]$Names)
    $sb = [System.Text.StringBuilder]::new()
    # Constants used by the logic functions.
    [void]$sb.AppendLine('$Script:AppName = ' + "'" + $Script:AppName + "'")
    [void]$sb.AppendLine('$Script:AppVersion = ' + "'" + $Script:AppVersion + "'")
    [void]$sb.AppendLine('$Script:DefaultDnsServers = @(' + (($Script:DefaultDnsServers | ForEach-Object { "'" + $_ + "'" }) -join ', ') + ')')
    $pslJoined = ((@($Script:PublicSuffixSet) | Sort-Object) | ForEach-Object { "'" + $_ + "'" }) -join ','
    [void]$sb.AppendLine('$Script:PublicSuffixSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)')
    [void]$sb.AppendLine('foreach ($s in @(' + $pslJoined + ')) { [void]$Script:PublicSuffixSet.Add($s) }')
    [void]$sb.AppendLine('')
    foreach ($n in $Names) {
        [void]$sb.AppendLine((Get-FunctionDefinitionText -Name $n))
        [void]$sb.AppendLine('')
    }
    return $sb.ToString()
}

# =====================================================================
# Region: Entry classification and normalization (TZ 2.2.1, 3.2, 3.3)
# =====================================================================

function Test-FqdnSyntax {
    # Validates a lowercase FQDN: allowed characters, label lengths,
    # at least two labels. Returns @{ Valid = bool; Reason = string }.
    param([string]$Domain)
    $r = @{ Valid = $false; Reason = '' }
    if ([string]::IsNullOrWhiteSpace($Domain)) { $r.Reason = 'empty string'; return $r }
    if ($Domain.Length -gt 253) { $r.Reason = 'length exceeds 253 characters'; return $r }
    if ($Domain.Contains('*')) { $r.Reason = 'contains forbidden "*"'; return $r }
    $labels = $Domain.Split('.')
    if ($labels.Count -lt 2) { $r.Reason = 'at least two labels required (e.g. example.com)'; return $r }
    foreach ($lbl in $labels) {
        if ($lbl.Length -eq 0) { $r.Reason = 'empty label (consecutive dots)'; return $r }
        if ($lbl.Length -gt 63) { $r.Reason = 'label longer than 63 characters'; return $r }
        if ($lbl -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$') {
            $bad = $lbl.ToCharArray() | Where-Object { "$_" -notmatch '[a-z0-9-]' } | Select-Object -First 1
            if ($bad) { $r.Reason = ('invalid character "' + $bad + '"') }
            else { $r.Reason = 'label starts or ends with "-"' }
            return $r
        }
    }
    if ($labels[$labels.Count - 1] -match '^[0-9]+$') { $r.Reason = 'top-level label cannot be numeric'; return $r }
    $r.Valid = $true
    return $r
}

function Get-EntryKind {
    # Classifies a cleaned text as: 'Domain', 'IPv4', 'IPv4/CIDR', 'IPv6',
    # 'IPv6/CIDR' or 'Unknown'. Handles both domains and IP entries, which
    # KeeneticOS object-group fqdn lists may contain (TZ 2.1.3).
    param([string]$Text)
    $t = $Text.Trim()
    if ($t.Length -eq 0) { return 'Unknown' }
    if ($t.Contains(':')) {
        # IPv6 address or IPv6 CIDR (contains a colon, cannot be a domain).
        if ($t -match '^(.+)/([0-9]{1,3})$') {
            $base = $Matches[1]
            $prefix = [int]$Matches[2]
            $ip = $null
            if ($prefix -ge 0 -and $prefix -le 128 -and [System.Net.IPAddress]::TryParse($base, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                return 'IPv6/CIDR'
            }
            return 'Unknown'
        }
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($t, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return 'IPv6'
        }
        return 'Unknown'
    }
    if ($t -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$') {
        $slash = $t.IndexOf('/')
        if ($slash -ge 0) {
            $base = $t.Substring(0, $slash)
            $prefix = [int]$t.Substring($slash + 1)
            $ip = $null
            if ($prefix -ge 0 -and $prefix -le 32 -and [System.Net.IPAddress]::TryParse($base, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                return 'IPv4/CIDR'
            }
            return 'Unknown'
        }
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($t, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            return 'IPv4'
        }
        return 'Unknown'
    }
    if ((Test-FqdnSyntax $t.ToLowerInvariant()).Valid) { return 'Domain' }
    return 'Unknown'
}

function ConvertTo-NormalizedEntry {
    # Normalizes one raw list entry (TZ 2.2.1, 3.2, 3.3):
    # strips quotes, protocol, userinfo, path/query/fragment, port, trailing
    # dot; converts IDN to punycode; lowercases; validates syntax.
    # Returns @{ Raw; Ok; Value; Error; ContainsWildcard; HadProtocol; HadPath; WasIdn; Kind }.
    param([string]$Raw)
    $res = @{
        Raw = $Raw; Ok = $false; Value = ''; Error = ''; Kind = ''
        ContainsWildcard = $false; HadProtocol = $false; HadPath = $false; WasIdn = $false
    }
    $t = $Raw.Trim()
    if ($t.Length -eq 0) { $res.Error = 'empty string'; return $res }
    if ($t.Length -ge 2 -and $t.StartsWith('"') -and $t.EndsWith('"')) {
        $t = $t.Substring(1, $t.Length - 2).Trim()
    }
    if ($t -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
        $res.HadProtocol = $true
        $t = $t -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', ''
    }
    if ($t.Contains('@')) {
        # Drop userinfo, keep the host part only.
        $idx = $t.LastIndexOf('@')
        $t = $t.Substring($idx + 1)
    }
    # A trailing "/24" on a valid IP/CIDR base is a prefix, not a path:
    # keep it intact so IP entries survive normalization (TZ 2.2.5).
    $isCidr = $false
    if ($t -match '^(.+)/([0-9]{1,3})$') {
        $cidrBase = $Matches[1]
        $cidrPrefix = [int]$Matches[2]
        $probeIp = $null
        if ($cidrPrefix -ge 0 -and $cidrPrefix -le 128 -and [System.Net.IPAddress]::TryParse($cidrBase, [ref]$probeIp)) {
            $isCidr = $true
        }
    }
    if (-not $isCidr) {
        $cut = $t.IndexOfAny([char[]]@('/', '?', '#'))
        if ($cut -ge 0) {
            $res.HadPath = $true
            $t = $t.Substring(0, $cut)
        }
    }
    # Strip a port suffix only when there is exactly one colon; IPv6
    # addresses contain several colons and must not be touched.
    if (($t.Split(':')).Count -eq 2 -and $t -match ':[0-9]{1,5}$') {
        $t = $t -replace ':[0-9]{1,5}$', ''
    }
    if ($t.EndsWith('.')) { $t = $t.TrimEnd('.') }
    if ($t.Length -eq 0) { $res.Error = 'empty after removing protocol/path'; return $res }
    if ($t.Contains('*')) {
        # The "*" character is forbidden in KeeneticOS domain names (TZ 2.2.1).
        $res.ContainsWildcard = $true
        $res.Error = 'contains forbidden "*"'
        $res.Value = $t
        return $res
    }
    if ($t -match '[^\u0000-\u007F]') {
        try {
            $idn = New-Object System.Globalization.IdnMapping
            $t = $idn.GetAscii($t)
            $res.WasIdn = $true
        } catch {
            $res.Error = 'contains non-ASCII characters (IDN cannot be converted to punycode)'
            return $res
        }
    }
    $t = $t.ToLowerInvariant()
    $kind = Get-EntryKind $t
    switch ($kind) {
        'Domain' { $res.Ok = $true; $res.Value = $t; $res.Kind = 'Domain' }
        'IPv4' { $res.Ok = $true; $res.Value = $t; $res.Kind = 'IPv4' }
        'IPv4/CIDR' { $res.Ok = $true; $res.Value = $t; $res.Kind = 'IPv4/CIDR' }
        'IPv6' { $res.Ok = $true; $res.Value = $t; $res.Kind = 'IPv6' }
        'IPv6/CIDR' { $res.Ok = $true; $res.Value = $t; $res.Kind = 'IPv6/CIDR' }
        default { $res.Error = 'not a valid domain name, IPv4/IPv6 address or CIDR' }
    }
    return $res
}

# =====================================================================
# Region: Redundancy and IP-containment analysis (TZ 2.2.2, 2.2.5, 3.1)
# =====================================================================

function Test-IsPublicSuffix {
    # True when the domain is a known two-level public suffix ("co.uk" etc.).
    # Such a suffix must not be treated as a parent that covers registrable
    # domains (TZ 2.2.2).
    param([string]$Domain)
    return $Script:PublicSuffixSet.Contains($Domain)
}

function Find-RedundantDomains {
    # For every domain that is a subdomain of another entry in the list,
    # returns a mapping "subdomain -> parent domain". Multi-level zones are
    # handled correctly: "co.uk" (a public suffix) never covers "domain.co.uk".
    param([string[]]$Domains)
    $res = @{}
    if ($null -eq $Domains -or $Domains.Count -lt 2) { return $res }
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $Domains) { [void]$set.Add($d) }
    foreach ($d in $Domains) {
        $labels = $d.Split('.')
        for ($i = 1; $i -lt $labels.Count; $i++) {
            $parent = ($labels[$i..($labels.Count - 1)]) -join '.'
            if ($set.Contains($parent)) {
                if (-not (Test-IsPublicSuffix $parent)) {
                    $res[$d] = $parent
                    break
                }
            }
        }
    }
    return $res
}

function ConvertTo-IPv4UInt {
    # Converts 4 address bytes into an unsigned integer.
    param([byte[]]$Bytes)
    return (([uint32]$Bytes[0] -shl 24) -bor ([uint32]$Bytes[1] -shl 16) -bor ([uint32]$Bytes[2] -shl 8) -bor [uint32]$Bytes[3])
}

function Get-IPv4NetworkInfo {
    # Parses "a.b.c.d" or "a.b.c.d/p" into @{ Net; Mask; Prefix }.
    # The network address is masked, so "10.0.0.1/24" and "10.0.0.0/24"
    # describe the same network (KeeneticOS accepts host bits, see TZ 2.2.5).
    param([string]$Text)
    $slash = $Text.IndexOf('/')
    $baseStr = $Text
    $prefix = 32
    if ($slash -ge 0) {
        $baseStr = $Text.Substring(0, $slash)
        $prefix = [int]$Text.Substring($slash + 1)
    }
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($baseStr, [ref]$ip)) { return $null }
    $bytes = $ip.GetAddressBytes()
    if ($bytes.Length -ne 4) { return $null }
    $u = ConvertTo-IPv4UInt $bytes
    $mask = [uint32]0
    if ($prefix -gt 0) {
        $mask = ([uint32]::MaxValue -shl (32 - $prefix)) -band [uint32]::MaxValue
    }
    return @{ Net = ($u -band $mask); Mask = $mask; Prefix = $prefix }
}

function Test-IPv4Covered {
    # True when $Cand is inside network $Cover (equal prefix + same network
    # counts as covered, which removes equivalent networks too).
    param($Cand, $Cover)
    if ($Cover.Prefix -gt $Cand.Prefix) { return $false }
    if ($Cover.Prefix -eq 0) { return $true }
    $shift = 32 - $Cover.Prefix
    return (($Cand.Net -shr $shift) -eq ($Cover.Net -shr $shift))
}

function Get-IPv6AddrBytes {
    # Parses an IPv6 address into 16 bytes, or returns $null.
    param([string]$BaseStr)
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($BaseStr, [ref]$ip)) { return $null }
    $bytes = $ip.GetAddressBytes()
    if ($bytes.Length -ne 16) { return $null }
    return $bytes
}

function Test-IPv6Covered {
    # True when the first $CoverPrefix bits of $Cand match $Cover.
    param([byte[]]$Cand, [int]$CandPrefix, [byte[]]$Cover, [int]$CoverPrefix)
    if ($CoverPrefix -gt $CandPrefix) { return $false }
    if ($CoverPrefix -eq 0) { return $true }
    $full = [Math]::Floor($CoverPrefix / 8)
    $rem = $CoverPrefix % 8
    for ($i = 0; $i -lt $full; $i++) {
        if ($Cand[$i] -ne $Cover[$i]) { return $false }
    }
    if ($rem -gt 0) {
        $mask = [byte]((0xFF -shl (8 - $rem)) -band 0xFF)
        if (($Cand[$full] -band $mask) -ne ($Cover[$full] -band $mask)) { return $false }
    }
    return $true
}

function Remove-CoveredIpEntries {
    # Removes IP/CIDR entries fully covered by a wider subnet from the same
    # list (optional per TZ 2.2.5). Mutates the record list in place.
    param($Records, [bool]$Enabled, $Stats)
    if (-not $Enabled) { return }
    $ipRecs = @($Records | Where-Object { $_.Status -eq 'Kept' -and $_.Kind -in @('IPv4', 'IPv4/CIDR', 'IPv6', 'IPv6/CIDR') })
    if ($ipRecs.Count -eq 0) { return }

    # --- IPv4 ---
    $v4 = @($ipRecs | Where-Object { $_.Kind -in @('IPv4', 'IPv4/CIDR') })
    foreach ($r in $v4) { $r.Info = Get-IPv4NetworkInfo ([string]$r.Value) }
    $sorted = @($v4 | Where-Object { $null -ne $_.Info } | Sort-Object -Property { $_.Info.Prefix } -Stable)
    $kept = New-Object System.Collections.Generic.List[object]
    foreach ($r in $sorted) {
        $coveredBy = $null
        foreach ($k in $kept) {
            if (Test-IPv4Covered -Cand $r.Info -Cover $k.Info) { $coveredBy = $k; break }
        }
        if ($null -ne $coveredBy) {
            $r.Status = 'Removed'
            $r.Reason = 'IP covered by subnet'
            $r.Details = ('included in "' + $coveredBy.Value + '"')
            $Stats.CoveredIp++
        } else {
            [void]$kept.Add($r)
        }
    }

    # --- IPv6 ---
    $v6 = @($ipRecs | Where-Object { $_.Kind -in @('IPv6', 'IPv6/CIDR') })
    $kept6 = New-Object System.Collections.Generic.List[object]
    foreach ($r in $v6) {
        $slash = ([string]$r.Value).IndexOf('/')
        $prefix = 128
        $baseStr = [string]$r.Value
        if ($slash -ge 0) {
            $baseStr = ([string]$r.Value).Substring(0, $slash)
            $prefix = [int](([string]$r.Value).Substring($slash + 1))
        }
        $bytes = Get-IPv6AddrBytes $baseStr
        if ($null -eq $bytes) { continue }
        $r.Info = @{ Bytes = $bytes; Prefix = $prefix }
    }
    $sorted6 = @($v6 | Where-Object { $null -ne $_.Info } | Sort-Object -Property { $_.Info.Prefix } -Stable)
    foreach ($r in $sorted6) {
        $coveredBy = $null
        foreach ($k in $kept6) {
            if (Test-IPv6Covered -Cand $r.Info.Bytes -CandPrefix $r.Info.Prefix -Cover $k.Info.Bytes -CoverPrefix $k.Info.Prefix) {
                $coveredBy = $k; break
            }
        }
        if ($null -ne $coveredBy) {
            $r.Status = 'Removed'
            $r.Reason = 'IP covered by subnet'
            $r.Details = ('included in "' + $coveredBy.Value + '"')
            $Stats.CoveredIp++
        } else {
            [void]$kept6.Add($r)
        }
    }
}

# =====================================================================
# Region: List analysis pipeline (TZ 2.2.x, 3.x)
# =====================================================================

function Invoke-ListAnalysis {
    # Stage A of the check: syntax/normalization, case-insensitive dedup,
    # redundancy (parent domains) and optional IP containment.
    # DNS resolvability is performed later by the caller (parallel stage).
    param($Group, $Options)

    $recs = New-Object System.Collections.Generic.List[object]
    $stats = @{ Raw = 0; Duplicates = 0; Redundant = 0; Invalid = 0; Wildcard = 0; CoveredIp = 0; Dead = 0; Unresolved = 0 }

    # --- Stage 1: normalization and syntax validation ---
    foreach ($raw in $Group.Includes) {
        $stats.Raw++
        $n = ConvertTo-NormalizedEntry -Raw ([string]$raw)
        $rec = [ordered]@{ Raw = [string]$raw; Value = ''; Kind = ''; Status = 'Kept'; Reason = ''; Details = '' }
        if (-not $n.Ok) {
            if ($n.ContainsWildcard -and (-not $Options.RemoveWildcard)) {
                # User chose to keep "*" entries (TZ 3.2: "at the user's discretion").
                $rec.Value = [string]$n.Value
                $rec.Kind = 'Other'
                $rec.Reason = 'Contains "*" - kept by option'
            } else {
                if ($n.ContainsWildcard) {
                    $rec.Reason = 'Contains "*" (forbidden in KeeneticOS)'
                    $stats.Wildcard++
                } else {
                    $rec.Reason = 'Invalid entry'
                    $stats.Invalid++
                }
                $rec.Details = [string]$n.Error
                $rec.Status = 'Removed'
            }
        } else {
            $rec.Value = [string]$n.Value
            $rec.Kind = [string]$n.Kind
        }
        [void]$recs.Add($rec)
    }

    # --- Stage 2: exact duplicates, case-insensitive (TZ 2.2.3, 3.5) ---
    $seen = @{}
    foreach ($rec in $recs) {
        if ($rec.Status -ne 'Kept') { continue }
        $key = ([string]$rec.Value).ToLowerInvariant()
        if ($seen.ContainsKey($key)) {
            $rec.Status = 'Removed'
            $rec.Reason = 'Duplicate'
            $rec.Details = ('duplicates "' + $seen[$key] + '"')
            $stats.Duplicates++
        } else {
            $seen[$key] = [string]$rec.Value
        }
    }

    # --- Stage 3: redundancy against parent domains (TZ 2.2.2, 3.1) ---
    $domainRecs = @($recs | Where-Object { $_.Status -eq 'Kept' -and $_.Kind -eq 'Domain' })
    if ($domainRecs.Count -ge 2) {
        $domainValues = [string[]]($domainRecs | ForEach-Object { [string]$_.Value })
        $redundant = Find-RedundantDomains -Domains $domainValues
        foreach ($rec in $domainRecs) {
            $v = [string]$rec.Value
            if ($redundant.ContainsKey($v)) {
                $rec.Status = 'Removed'
                $rec.Reason = 'Redundant entry'
                $rec.Details = ('covered by parent domain "' + $redundant[$v] + '"')
                $stats.Redundant++
            }
        }
    }

    # --- Stage 4: IP entries covered by wider subnets (TZ 2.2.5, optional) ---
    Remove-CoveredIpEntries -Records $recs -Enabled ([bool]$Options.IpContainment) -Stats $stats

    return @{ Records = $recs; Stats = $stats }
}

function Complete-ListCheck {
    # Stage C of the check: applies DNS results, builds the final kept entry
    # list, per-entry report rows and per-list statistics (TZ 2.3.1, 2.3.3).
    param($Group, $Analysis, $DnsResults, $Options)

    $stats = $Analysis.Stats
    foreach ($rec in $Analysis.Records) {
        if ($rec.Status -eq 'Kept' -and $rec.Kind -eq 'Domain' -and $null -ne $DnsResults -and $DnsResults.ContainsKey([string]$rec.Value)) {
            $r = $DnsResults[[string]$rec.Value]
            # Three-valued DNS verdict: 'Dead' is reserved for a definitive
            # NXDOMAIN from every configured server. Timeouts, SERVFAIL and
            # cancellations are 'Indeterminate' - the entry is kept with an
            # explicit note unless the aggressive removal option is set.
            $verdict = 'Indeterminate'
            if ($r.ContainsKey('Verdict')) { $verdict = [string]$r['Verdict'] }
            elseif ($r.ContainsKey('Alive')) { if ($r['Alive']) { $verdict = 'Alive' } else { $verdict = 'Dead' } }
            switch ($verdict) {
                'Alive' {
                    $rec.Details = ('DNS: ' + [string]$r['Reason'])
                }
                'Dead' {
                    $rec.Status = 'Removed'
                    $rec.Reason = 'Dead domain'
                    $rec.Details = [string]$r['Reason']
                    $stats.Dead++
                }
                default {
                    if ($Options.AggressiveDeadRemoval) {
                        # Optional strict mode: unconfirmed domains are removed too.
                        $rec.Status = 'Removed'
                        $rec.Reason = 'Dead domain (aggressive)'
                        $rec.Details = [string]$r['Reason']
                        $stats.Dead++
                    } else {
                        $rec.Details = ('DNS: unresolved, kept (' + [string]$r['Reason'] + ')')
                        $stats.Unresolved++
                    }
                }
            }
        }
    }

    $kept = New-Object System.Collections.Generic.List[string]
    $rows = New-Object System.Collections.Generic.List[object]
    # The friendly list name is used for display and for output files; the
    # internal object-group name is kept alongside for exact mapping back to
    # the router (it is the name the CLI and the web UI "object-group" show).
    $dispName = Get-ListDisplayName -Group $Group
    $internalName = [string]$Group['Name']
    foreach ($rec in $Analysis.Records) {
        if ($rec.Status -eq 'Kept') { [void]$kept.Add([string]$rec.Value) }
        $statusText = 'Removed'
        if ($rec.Status -eq 'Kept') { $statusText = 'Kept' }
        [void]$rows.Add([ordered]@{
                'List' = $dispName
                'Internal name' = $internalName
                'Entry (raw)' = [string]$rec.Raw
                'Normalized' = [string]$rec.Value
                'Type' = [string]$rec.Kind
                'Status' = $statusText
                'Reason' = [string]$rec.Reason
                'Details' = [string]$rec.Details
            })
    }

    # KeeneticOS exclude entries are directives, not list members: they cannot
    # be represented in a flat text file, so they are reported for manual
    # re-upload in the web UI.
    foreach ($ex in $Group.Excludes) {
        [void]$rows.Add([ordered]@{
                'List' = $dispName
                'Internal name' = $internalName
                'Entry (raw)' = [string]$ex
                'Normalized' = [string]$ex
                'Type' = 'Domain'
                'Status' = 'Exclusion'
                'Reason' = 'exclude entry (KeeneticOS directive)'
                'Details' = 'not an include entry; re-add it via the web UI if needed'
            })
    }

    return @{ Kept = $kept; Stats = $stats; Rows = $rows }
}

# =====================================================================
# Region: Saving results (TZ 2.3.2, 2.3.3, 4.3)
# =====================================================================

function Get-ListDisplayName {
    # Returns the user-visible list name: the description stored on the
    # router (the friendly name shown in the KeeneticOS web UI) when set,
    # otherwise the internal object-group identifier (e.g. "domain-list1").
    param($Group)
    if ($null -eq $Group) { return '' }
    $desc = ''
    if ($Group -is [System.Collections.IDictionary] -and $Group.Contains('Description')) {
        $desc = [string]$Group['Description']
    }
    if ($desc.Trim().Length -gt 0) { return $desc.Trim() }
    if ($Group -is [System.Collections.IDictionary]) { return [string]$Group['Name'] }
    return [string]$Group.Name
}

function Get-OutputFileBase {
    # Builds a unique, file-system-safe base name for the output files of
    # one list: the friendly description when present, otherwise the
    # internal name. Collisions (two lists with the same friendly name) are
    # resolved by appending the internal name or a numeric suffix.
    param([string]$DisplayName, [string]$InternalName, $UsedTable)
    $base = Sanitize-FileName $DisplayName
    if ($UsedTable.ContainsKey($base)) {
        $alt = $base + '_' + (Sanitize-FileName $InternalName)
        if (-not $UsedTable.ContainsKey($alt)) {
            $base = $alt
        } else {
            $n = 2
            while ($UsedTable.ContainsKey($base + '_' + $n)) { $n++ }
            $base = $base + '_' + $n
        }
    }
    [void]$UsedTable.Add($base, $true)
    return $base
}

function Sanitize-FileName {
    # Removes characters that are invalid in Windows file names.
    param([string]$Name)
    $safe = ($Name -replace '[\\/:*?"<>|]', '_').Trim()
    if ($safe.Length -gt 100) { $safe = $safe.Substring(0, 100) }
    if ($safe.Length -eq 0) { $safe = 'unnamed_list' }
    return $safe
}

function Save-CleanedList {
    # Saves the cleaned list as UTF-8 (with BOM) text, one entry per line,
    # named "<list>_cleaned.txt" (TZ 2.3.2). FileBase comes from
    # Get-OutputFileBase (friendly list name, made unique and safe).
    param([string]$FileBase, [string[]]$Entries, [string]$OutDir)
    $path = Join-Path $OutDir ((Sanitize-FileName $FileBase) + '_cleaned.txt')
    [System.IO.File]::WriteAllLines($path, $Entries, [System.Text.UTF8Encoding]::new($true))
    return $path
}

function Save-DeletedEntries {
    # Saves the entries removed during the check to "<list>_deleted.txt"
    # (TZ 2.3: deleted records under the list name with the _deleted suffix)
    # together with the removal reason for each entry, for manual analysis.
    # Format: one line per removed entry: "entry<TAB>reason<TAB>details".
    # The file is created only when at least one entry was removed; returns
    # $null otherwise.
    param([string]$FileBase, [string]$DisplayName, [string]$InternalName, $Rows, [string]$OutDir)
    $removed = @($Rows | Where-Object { [string]$_['Status'] -eq 'Removed' })
    if ($removed.Count -eq 0) { return $null }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('# List: ' + $DisplayName + ' (internal name: ' + $InternalName + ')')
    [void]$sb.AppendLine('# Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    [void]$sb.AppendLine('# Removed entries: ' + $removed.Count)
    [void]$sb.AppendLine('# This file is for manual analysis only - do NOT upload it to the router.')
    [void]$sb.AppendLine('# One line per removed entry: entry<TAB>reason<TAB>details')
    foreach ($r in $removed) {
        $vEntry = [string]$r['Entry (raw)']
        $vNorm = [string]$r['Normalized']
        $vReason = [string]$r['Reason']
        $vDetails = [string]$r['Details']
        if ($vNorm.Length -gt 0 -and $vNorm -ne $vEntry) {
            if ($vDetails.Length -gt 0) { $vDetails = $vDetails + '; ' }
            $vDetails = $vDetails + 'normalized: ' + $vNorm
        }
        [void]$sb.AppendLine($vEntry + "`t" + $vReason + "`t" + $vDetails)
    }
    $path = Join-Path $OutDir ((Sanitize-FileName $FileBase) + '_deleted.txt')
    [System.IO.File]::WriteAllText($path, $sb.ToString(), [System.Text.UTF8Encoding]::new($true))
    return $path
}

function ConvertTo-CsvField {
    # Quotes a CSV field when it contains the separator, quotes or newlines.
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    if ($Text -match '[;\r\n"]') {
        return ('"' + ($Text -replace '"', '""') + '"')
    }
    return $Text
}

function Save-ReportCsv {
    # Saves the detailed per-entry report (TZ 2.3.3, user-selected format)
    # as semicolon-separated CSV in UTF-8 with BOM (Excel-friendly).
    # "List" is the friendly list name; "Internal name" is the object-group
    # identifier on the router (e.g. "domain-list1").
    param($Rows, [string]$OutDir, [string]$FileName = 'report.csv')
    $path = Join-Path $OutDir $FileName
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('List;Internal name;Entry (raw);Normalized;Type;Status;Reason;Details')
    foreach ($r in $Rows) {
        # Values are extracted into variables first: inside argument mode
        # a "[string]$r['Key']" token would not evaluate as intended.
        $vList = [string]$r['List']
        $vInt = [string]$r['Internal name']
        $vRaw = [string]$r['Entry (raw)']
        $vNorm = [string]$r['Normalized']
        $vType = [string]$r['Type']
        $vStatus = [string]$r['Status']
        $vReason = [string]$r['Reason']
        $vDetails = [string]$r['Details']
        $line = (ConvertTo-CsvField $vList) + ';' +
        (ConvertTo-CsvField $vInt) + ';' +
        (ConvertTo-CsvField $vRaw) + ';' +
        (ConvertTo-CsvField $vNorm) + ';' +
        (ConvertTo-CsvField $vType) + ';' +
        (ConvertTo-CsvField $vStatus) + ';' +
        (ConvertTo-CsvField $vReason) + ';' +
        (ConvertTo-CsvField $vDetails)
        [void]$sb.AppendLine($line)
    }
    [System.IO.File]::WriteAllText($path, $sb.ToString(), [System.Text.UTF8Encoding]::new($true))
    return $path
}

# =====================================================================
# Region: DNS client (TZ 2.2.4)
# =====================================================================
# A custom minimal DNS client is used instead of Resolve-DnsName because
# Resolve-DnsName in PowerShell 5.1 has no timeout parameter and cannot be
# pointed at specific servers with strict per-query timing. The client builds
# standard query packets, parses response headers/answers and distinguishes
# NOERROR / NXDOMAIN / SERVFAIL / timeout, which is exactly what the
# "dead domain" logic needs. Additional hardening:
#   - truncated UDP replies (TC flag) are retried over TCP (port 53, with
#     the 2-byte length prefix framing);
#   - the question section of every reply is matched against the sent
#     QNAME/QTYPE, so spoofed or late packets are rejected;
#   - one UdpClient per server is reused across the queries of a domain
#     check instead of creating a new socket for every single query.

function New-DnsQueryPacket {
    # Builds a standard DNS query packet (RD flag set, one question).
    # DNS uses network byte order (big-endian), so all 16-bit fields are
    # written manually - BinaryWriter would emit little-endian values.
    param([string]$Name, [int]$QType, [int]$Id)
    $out = New-Object System.Collections.Generic.List[byte]
    [void]$out.Add([byte](($Id -shr 8) -band 0xFF))          # ID hi
    [void]$out.Add([byte]($Id -band 0xFF))                   # ID lo
    [void]$out.Add([byte]0x01)                               # flags hi: RD
    [void]$out.Add([byte]0x00)                               # flags lo
    [void]$out.Add([byte]0x00); [void]$out.Add([byte]0x01)   # QDCOUNT = 1
    [void]$out.Add([byte]0x00); [void]$out.Add([byte]0x00)   # ANCOUNT = 0
    [void]$out.Add([byte]0x00); [void]$out.Add([byte]0x00)   # NSCOUNT = 0
    [void]$out.Add([byte]0x00); [void]$out.Add([byte]0x00)   # ARCOUNT = 0
    foreach ($label in $Name.Split('.')) {
        $b = [System.Text.Encoding]::ASCII.GetBytes($label)
        [void]$out.Add([byte]$b.Length)
        foreach ($c in $b) { [void]$out.Add($c) }
    }
    [void]$out.Add([byte]0)                                  # root label
    [void]$out.Add([byte](($QType -shr 8) -band 0xFF))       # QTYPE hi (1=A, 2=NS, 28=AAAA)
    [void]$out.Add([byte]($QType -band 0xFF))                # QTYPE lo
    [void]$out.Add([byte]0x00); [void]$out.Add([byte]0x01)   # QCLASS = IN
    return $out.ToArray()
}

function Skip-DnsName {
    # Advances past a (possibly compressed) DNS name starting at $Offset.
    # Sets $EndOffset to the position right after the name in the original
    # stream (accounting for the first compression pointer, if any).
    param([byte[]]$Data, [int]$Offset, [ref]$EndOffset)
    $i = $Offset
    $end = $Offset
    $jumped = $false
    $guard = 0
    while ($true) {
        if ($i -ge $Data.Length -or $guard -gt 128) { break }
        $len = $Data[$i]
        if ($len -eq 0) {
            if (-not $jumped) { $end = $i + 1 }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if (-not $jumped) { $end = $i + 2 }
            # Cast to int: -shl keeps the left operand type, and byte overflow wraps.
            $i = ((([int]$len -band 0x3F) -shl 8) -bor [int]$Data[$i + 1])
            $jumped = $true
            $guard++
            continue
        }
        $i += 1 + $len
    }
    $EndOffset.Value = $end
}

function Read-DnsName {
    # Decodes a (possibly compressed) DNS name starting at $Offset into its
    # dotted text form. Sets $EndOffset to the position right after the name
    # in the original stream (accounting for the first compression pointer).
    # Returns '' when the name cannot be parsed, so the caller can reject a
    # malformed or hostile packet instead of silently misparsing it.
    param([byte[]]$Data, [int]$Offset, [ref]$EndOffset)
    $labels = New-Object System.Collections.Generic.List[string]
    $i = $Offset
    $end = $Offset
    $jumped = $false
    $ok = $false
    $guard = 0
    while ($true) {
        if ($i -ge $Data.Length -or $guard -gt 128) { return '' }
        $len = [int]$Data[$i]
        if ($len -eq 0) {
            $ok = $true
            if (-not $jumped) { $end = $i + 1 }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if ($i + 1 -ge $Data.Length) { return '' }
            if (-not $jumped) { $end = $i + 2 }
            # Cast to int: -shl keeps the left operand type, and byte overflow wraps.
            $i = ((([int]$len -band 0x3F) -shl 8) -bor [int]$Data[$i + 1])
            $jumped = $true
            $guard++
            continue
        }
        if (($len -band 0xC0) -ne 0) { return '' }   # 0x40/0x80 label types are not used here
        if ($i + 1 + $len -gt $Data.Length) { return '' }
        $b = New-Object byte[] $len
        [Array]::Copy($Data, $i + 1, $b, 0, $len)
        [void]$labels.Add([System.Text.Encoding]::ASCII.GetString($b))
        $i += 1 + $len
        $guard++
    }
    if (-not $ok) { return '' }
    $EndOffset.Value = $end
    return ($labels -join '.')
}

function Read-DnsResponse {
    # Parses a DNS response: returns Valid, Rcode (0=NOERROR, 3=NXDOMAIN,
    # 2=SERVFAIL...), the list of A/AAAA addresses, whether NS records were
    # present and whether the reply is truncated (TC=1: the UDP payload was
    # cut and the same query must be repeated over TCP).
    # The question section is verified against the sent query (QNAME
    # case-insensitive and QTYPE): a reply with a matching ID but a different
    # question is treated as invalid (spoofed or late packet protection).
    param([byte[]]$Data, [int]$ExpectedId, [string]$ExpectedName = '', [int]$ExpectedQType = 0)
    $res = @{ Valid = $false; Rcode = -1; Addresses = @(); HasNs = $false; Truncated = $false }
    if ($null -eq $Data -or $Data.Length -lt 12) { return $res }
    # All 16-bit fields are big-endian; cast bytes to int first because
    # PowerShell -shl keeps the left operand type (byte overflow wraps).
    $id = (([int]$Data[0] -shl 8) -bor [int]$Data[1])
    if ($id -ne $ExpectedId) { return $res }
    $res.Truncated = ((([int]$Data[2] -band 0x02)) -ne 0)    # TC flag (byte 2, bit 0x02)
    $res.Rcode = [int]($Data[3] -band 0x0F)
    $ancount = (([int]$Data[6] -shl 8) -bor [int]$Data[7])
    $nscount = (([int]$Data[8] -shl 8) -bor [int]$Data[9])
    $offset = 12
    $qname = Read-DnsName -Data $Data -Offset $offset -EndOffset ([ref]$offset)   # question name
    if ($qname -eq '' -or $offset + 4 -gt $Data.Length) { return $res }
    $qtype = (([int]$Data[$offset] -shl 8) -bor [int]$Data[$offset + 1])
    if ($ExpectedName.Length -gt 0) {
        if ($qname.TrimEnd('.').ToLowerInvariant() -ne $ExpectedName.TrimEnd('.').ToLowerInvariant()) { return $res }
    }
    if ($ExpectedQType -gt 0 -and $qtype -ne $ExpectedQType) { return $res }
    $offset += 4                                                          # QTYPE + QCLASS
    $addrs = New-Object System.Collections.Generic.List[string]
    $total = $ancount + $nscount
    for ($i = 0; $i -lt $total; $i++) {
        if ($offset -ge $Data.Length) { break }
        Skip-DnsName -Data $Data -Offset $offset -EndOffset ([ref]$offset)   # answer name
        if ($offset + 10 -gt $Data.Length) { break }
        $type = (([int]$Data[$offset] -shl 8) -bor [int]$Data[$offset + 1])
        $offset += 2   # skip TYPE (already read)
        $offset += 2   # skip CLASS
        $offset += 4   # skip TTL
        $rdlen = (([int]$Data[$offset] -shl 8) -bor [int]$Data[$offset + 1])
        $offset += 2
        if ($offset + $rdlen -gt $Data.Length) { break }
        if ($type -eq 1 -and $rdlen -eq 4) {
            # A
            $b = [byte[]]::new(4)
            [Array]::Copy($Data, $offset, $b, 0, 4)
            [void]$addrs.Add(([System.Net.IPAddress]::new($b)).ToString())
        } elseif ($type -eq 28 -and $rdlen -eq 16) {
            # AAAA
            $b = [byte[]]::new(16)
            [Array]::Copy($Data, $offset, $b, 0, 16)
            [void]$addrs.Add(([System.Net.IPAddress]::new($b)).ToString())
        } elseif ($type -eq 2) {
            # NS
            $res.HasNs = $true
        }
        $offset += $rdlen
    }
    $res.Addresses = $addrs.ToArray()
    $res.Valid = $true
    return $res
}

function New-DnsUdpClient {
    # Creates a UdpClient connected to $Server:53 with the given timeouts, or
    # returns $null. The caller owns the client and reuses it for several
    # queries (A/AAAA/NS, all attempts), then closes it: this avoids creating
    # thousands of short-lived sockets in parallel runs.
    param([string]$Server, [int]$TimeoutMs)
    $srvIp = $null
    if (-not [System.Net.IPAddress]::TryParse($Server, [ref]$srvIp)) { return $null }
    $udp = $null
    try {
        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Client.SendTimeout = $TimeoutMs
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect([System.Net.IPEndPoint]::new($srvIp, 53))
        return $udp
    } catch {
        if ($udp) { try { $udp.Close() } catch { } }
        return $null
    }
}

function Invoke-DnsQueryUdp {
    # Sends one DNS query over an EXISTING (reused) UdpClient and waits up to
    # $TimeoutMs. Returns @{ Valid; Rcode; Addresses; HasNs; Truncated } -
    # Valid=false on timeout or transport error (retries are the caller's
    # responsibility). The client is NOT closed here: its owner reuses it.
    # A late reply from a previously timed-out query can be consumed first;
    # the ID/QNAME check in Read-DnsResponse rejects it and the caller's
    # retry resolves the race.
    param($Udp, [string]$Name, [int]$QType, [int]$TimeoutMs)
    $fail = @{ Valid = $false; Rcode = -1; Addresses = @(); HasNs = $false; Truncated = $false }
    if ($null -eq $Udp) { return $fail }
    $id = Get-Random -Minimum 1 -Maximum 65534
    $packet = New-DnsQueryPacket -Name $Name -QType $QType -Id $id
    try {
        [void]$Udp.Send($packet, $packet.Length)
        $any = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        $data = $Udp.Receive([ref]$any)
        return (Read-DnsResponse -Data $data -ExpectedId $id -ExpectedName $Name -ExpectedQType $QType)
    } catch {
        return $fail
    }
}

function Read-StreamExact {
    # Reads exactly $Count bytes from a network stream; returns $null when
    # the stream ends or errors before $Count bytes are available.
    param($Stream, [int]$Count)
    if ($Count -le 0) { return $null }
    $buf = New-Object byte[] $Count
    $read = 0
    while ($read -lt $Count) {
        try {
            $n = $Stream.Read($buf, $read, $Count - $read)
        } catch { return $null }
        if ($n -le 0) { return $null }
        $read += $n
    }
    return $buf
}

function Invoke-DnsQueryTcp {
    # Sends one DNS query over TCP port 53 and waits up to $TimeoutMs.
    # TCP DNS framing: 2-byte big-endian length prefix before the packet.
    # Used as the fallback when a UDP reply arrives truncated (TC=1).
    param([string]$Server, [string]$Name, [int]$QType, [int]$TimeoutMs)
    $fail = @{ Valid = $false; Rcode = -1; Addresses = @(); HasNs = $false; Truncated = $false }
    $srvIp = $null
    if (-not [System.Net.IPAddress]::TryParse($Server, [ref]$srvIp)) { return $fail }
    $id = Get-Random -Minimum 1 -Maximum 65534
    $packet = New-DnsQueryPacket -Name $Name -QType $QType -Id $id
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($srvIp, 53, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $fail }
        $tcp.Client.SendTimeout = $TimeoutMs
        $tcp.Client.ReceiveTimeout = $TimeoutMs
        $ns = $tcp.GetStream()
        $frame = New-Object byte[] ($packet.Length + 2)
        $frame[0] = [byte](($packet.Length -shr 8) -band 0xFF)
        $frame[1] = [byte]($packet.Length -band 0xFF)
        [Array]::Copy($packet, 0, $frame, 2, $packet.Length)
        [void]$ns.Write($frame, 0, $frame.Length)
        [void]$ns.Flush()
        $hdr = Read-StreamExact -Stream $ns -Count 2
        if ($null -eq $hdr) { return $fail }
        $msgLen = (([int]$hdr[0] -shl 8) -bor [int]$hdr[1])
        if ($msgLen -lt 12) { return $fail }
        $msg = Read-StreamExact -Stream $ns -Count $msgLen
        if ($null -eq $msg) { return $fail }
        return (Read-DnsResponse -Data $msg -ExpectedId $id -ExpectedName $Name -ExpectedQType $QType)
    } catch {
        return $fail
    } finally {
        try { $tcp.Close() } catch { }
    }
}

function Invoke-DnsQuery {
    # One logical DNS query: UDP first; when the UDP reply is truncated
    # (TC=1, typically a large NS section) the SAME query is repeated over
    # TCP, because the UDP payload is incomplete and must not be trusted.
    # $UdpTable is a per-caller hashtable "server -> UdpClient" reused across
    # queries; the caller closes the clients when done (see
    # Test-DomainResolvable).
    param($UdpTable, [string]$Server, [string]$Name, [int]$QType, [int]$TimeoutMs)
    $fail = @{ Valid = $false; Rcode = -1; Addresses = @(); HasNs = $false; Truncated = $false }
    if (-not $UdpTable.ContainsKey($Server)) {
        $c = New-DnsUdpClient -Server $Server -TimeoutMs $TimeoutMs
        if ($null -eq $c) { return $fail }
        $UdpTable[$Server] = $c
    }
    $r = Invoke-DnsQueryUdp -Udp $UdpTable[$Server] -Name $Name -QType $QType -TimeoutMs $TimeoutMs
    if ($r.Valid -and $r.Truncated) {
        $rt = Invoke-DnsQueryTcp -Server $Server -Name $Name -QType $QType -TimeoutMs $TimeoutMs
        if ($rt.Valid) { return $rt }
        # TCP fallback failed too: treat as transport failure (retryable)
        # instead of trusting the cut UDP payload.
        return $fail
    }
    return $r
}

function Test-DomainResolvable {
    # Checks whether a domain actually resolves (TZ 2.2.4). Tries A first,
    # then AAAA, then NS ("A record or AAAA record, or NS record if needed").
    # Runs $Attempts rounds over all $Servers, so a single transient DNS
    # failure does not kill a healthy domain (TZ 2.2.4 anti-false-positive).
    # Returns a three-valued verdict:
    #   Alive         - an A/AAAA/NS record was found;
    #   Dead          - NXDOMAIN from EVERY server (definitive negative);
    #   Indeterminate - timeout, SERVFAIL, cancellation, no records or any
    #                   mixed outcome: the caller keeps the entry unless the
    #                   "Aggressive dead-domain removal" option is set.
    # Shape: @{ Verdict = 'Alive'|'Dead'|'Indeterminate'; Alive = bool
    #          (kept for compatibility); Reason; Addresses }.
    param([string]$Domain, [string[]]$Servers, [int]$TimeoutMs, [int]$Attempts, $Sync)

    # One UdpClient per server, created once and reused for the A/AAAA/NS
    # queries of every attempt (previously: a new socket per single query).
    $udpByServer = @{}
    $nx = 0; $sf = 0; $to = 0; $norec = 0
    try {
        if ($Attempts -lt 1) { $Attempts = 1 }
        for ($a = 1; $a -le $Attempts; $a++) {
            foreach ($srv in $Servers) {
                if ($Sync -and $Sync.Cancel) {
                    # Cancellation is not a DNS answer: the domain was never
                    # checked, so it must NOT be treated as dead.
                    return @{ Verdict = 'Indeterminate'; Alive = $false; Reason = 'Cancelled'; Addresses = @() }
                }
                $r = Invoke-DnsQuery -UdpTable $udpByServer -Server $srv -Name $Domain -QType 1 -TimeoutMs $TimeoutMs
                if ($r.Valid) {
                    if ($r.Addresses.Count -gt 0) {
                        return @{ Verdict = 'Alive'; Alive = $true; Reason = 'A record'; Addresses = $r.Addresses }
                    }
                    if ($r.Rcode -eq 0) {
                        # NOERROR but no A records: try AAAA, then NS.
                        $r6 = Invoke-DnsQuery -UdpTable $udpByServer -Server $srv -Name $Domain -QType 28 -TimeoutMs $TimeoutMs
                        if ($r6.Valid -and $r6.Addresses.Count -gt 0) {
                            return @{ Verdict = 'Alive'; Alive = $true; Reason = 'AAAA record'; Addresses = $r6.Addresses }
                        }
                        $rNs = Invoke-DnsQuery -UdpTable $udpByServer -Server $srv -Name $Domain -QType 2 -TimeoutMs $TimeoutMs
                        if ($rNs.Valid -and $rNs.HasNs) {
                            return @{ Verdict = 'Alive'; Alive = $true; Reason = 'NS record (zone exists)'; Addresses = @() }
                        }
                        $norec++
                    } elseif ($r.Rcode -eq 3) { $nx++ }   # NXDOMAIN
                    else { $sf++ }                       # SERVFAIL and other errors
                } else {
                    $to++                                # timeout / transport error
                }
            }
        }
        # Dead ONLY when every response of every server was NXDOMAIN.
        # Everything else (timeout, SERVFAIL, no records, mixed outcomes)
        # stays Indeterminate: one flaky resolver must not drop a live
        # domain from routing.
        if ($nx -gt 0 -and $sf -eq 0 -and $to -eq 0 -and $norec -eq 0) {
            return @{ Verdict = 'Dead'; Alive = $false; Reason = 'NXDOMAIN (domain does not exist)'; Addresses = @() }
        }
        $parts = @()
        if ($to -gt 0) { $parts += 'timeout' }
        if ($sf -gt 0) { $parts += 'SERVFAIL' }
        if ($norec -gt 0) { $parts += 'no A/AAAA/NS records' }
        if ($nx -gt 0 -and ($sf -gt 0 -or $to -gt 0 -or $norec -gt 0)) { $parts += 'NXDOMAIN on some responses' }
        if ($parts.Count -eq 0) { $parts += 'no usable DNS response' }
        $reason = ($parts -join ', ')
        return @{ Verdict = 'Indeterminate'; Alive = $false; Reason = $reason; Addresses = @() }
    } finally {
        foreach ($c in $udpByServer.Values) { try { $c.Close() } catch { } }
    }
}

function Invoke-DnsCheckParallel {
    # Checks many domains in parallel using a runspace pool. Each worker
    # receives the function prelude text (runspaces do not inherit the parent
    # scope). Reports progress through the synchronized $Sync hashtable and
    # supports cancellation (TZ 2.4.2, 6.5).
    param(
        [string[]]$Items,
        [string[]]$Servers,
        [int]$TimeoutMs,
        [int]$Attempts,
        [int]$Threads,
        $Sync,
        [string]$Prelude
    )
    $results = @{}
    if ($null -eq $Items -or $Items.Count -eq 0) { return $results }

    # The worker script MUST start with its param() block (param is only
    # valid as the first statement of a script); function definitions from
    # the prelude follow, then the actual call.
    $workerScript = 'param($Domain, $Servers, $TimeoutMs, $Attempts, $Sync)' + "`r`n" +
    $Prelude + "`r`n" +
    'return (Test-DomainResolvable -Domain $Domain -Servers $Servers -TimeoutMs $TimeoutMs -Attempts $Attempts -Sync $Sync)'

    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Max(1, $Threads))
    $pool.Open()
    $jobs = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Generic.Queue[string]
    foreach ($d in $Items) { $queue.Enqueue($d) }
    $maxInFlight = [Math]::Max(1, $Threads)

    try {
        while ($queue.Count -gt 0 -or $jobs.Count -gt 0) {
            if ($Sync.Cancel) { $queue.Clear() }   # stop dispatching, drain in-flight
            while ($queue.Count -gt 0 -and $jobs.Count -lt $maxInFlight) {
                $d = $queue.Dequeue()
                $ps = [powershell]::Create()
                $ps.RunspacePool = $pool
                [void]$ps.AddScript($workerScript)
                [void]$ps.AddArgument($d)
                [void]$ps.AddArgument($Servers)
                [void]$ps.AddArgument($TimeoutMs)
                [void]$ps.AddArgument($Attempts)
                [void]$ps.AddArgument($Sync)
                $h = $ps.BeginInvoke()
                [void]$jobs.Add(@{ Ps = $ps; Handle = $h; Domain = $d })
            }
            for ($i = $jobs.Count - 1; $i -ge 0; $i--) {
                $j = $jobs[$i]
                if (-not $j.Handle.IsCompleted) { continue }
                $res = $null
                try {
                    $out = $j.Ps.EndInvoke($j.Handle)
                    if ($out -and $out.Count -gt 0) { $res = $out[$out.Count - 1] }
                } catch {
                    # A crashed worker is NOT a DNS verdict: mark Indeterminate
                    # so the entry is kept (never removed because of a worker
                    # failure).
                    $res = @{ Verdict = 'Indeterminate'; Alive = $false; Reason = ('Worker error: ' + $_.Exception.Message); Addresses = @() }
                }
                if ($null -eq $res) {
                    $res = @{ Verdict = 'Indeterminate'; Alive = $false; Reason = 'No result'; Addresses = @() }
                }
                $results[$j.Domain] = $res
                try { $j.Ps.Dispose() } catch { }
                $jobs.RemoveAt($i)
                $Sync.ProgressCur = ([int]$Sync.ProgressCur) + 1
                $done = [int]$Sync.ProgressCur
                if ($done -eq [int]$Sync.ProgressMax -or ($done % 25 -eq 0)) {
                    Write-Log ('DNS check progress: {0} of {1}' -f $done, $Sync.ProgressMax) 'DEBUG'
                }
            }
            Start-Sleep -Milliseconds 60
        }
    } finally {
        try { $pool.Close() } catch { }
        try { $pool.Dispose() } catch { }
    }
    if ($Sync.Cancel) {
        Write-Log 'DNS check was cancelled; partial results will be used.' 'WARN'
    }
    return $results
}

# =====================================================================
# Region: KeeneticOS RCI client (TZ 2.1.x, 4.4, 5.3)
# =====================================================================
# Authentication follows the standard KeeneticOS web-UI flow:
#   1) GET /auth -> 401 with X-NDM-Realm and X-NDM-Challenge headers;
#   2) md5 = MD5(login + ":" + realm + ":" + password) as lowercase hex;
#   3) key = SHA256(challenge + md5) as lowercase hex;
#   4) POST /auth {"login":..., "password": key} -> 200 + session cookie.
# If the /auth challenge flow is unavailable, HTTP Basic authentication is
# used as a fallback. The password exists in memory only (TZ 4.4).
# Commands are sent as JSON to POST /rci/ and mirror the CLI syntax.

function Read-HttpResponseText {
    # Reads the full body of an HttpWebResponse as UTF-8 text.
    param($Response)
    $text = ''
    try {
        $rs = $Response.GetResponseStream()
        $sr = New-Object System.IO.StreamReader($rs, [System.Text.Encoding]::UTF8)
        $text = $sr.ReadToEnd()
        $sr.Dispose()
    } catch { }
    try { $Response.Close() } catch { }
    return $text
}

function Invoke-HttpJson {
    # Performs an HTTP request against the router and returns
    # @{ Status; Body; Ok; Headers; Reachable }. Network-level failures are
    # rethrown as exceptions so callers can translate them into friendly
    # messages (TZ 2.1.4).
    param($Session, [string]$Method, [string]$Path, $BodyObject, [int]$TimeoutSec = 15)
    $out = @{ Status = 0; Body = ''; Ok = $false; Headers = @{}; Reachable = $false }
    $url = $Session.BaseUrl + $Path
    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = $Method
    $req.Timeout = $TimeoutSec * 1000
    $req.ReadWriteTimeout = $TimeoutSec * 1000
    $req.CookieContainer = $Session.Cookies
    $req.UserAgent = ($Script:AppName + '/' + $Script:AppVersion)
    $req.AllowAutoRedirect = $false
    $req.Proxy = $null   # talk to the router directly, bypass any system proxy
    if ($Session.BasicAuth) {
        $req.Headers.Add('Authorization', $Session.BasicAuth)
    }
    if ($null -ne $BodyObject) {
        $req.ContentType = 'application/json'
        $json = ConvertTo-Json -InputObject $BodyObject -Depth 12 -Compress
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $req.ContentLength = $bytes.Length
        $rs = $req.GetRequestStream()
        $rs.Write($bytes, 0, $bytes.Length)
        $rs.Dispose()
    }
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        $wex = $_.Exception
        if ($wex.Response) {
            $hresp = [System.Net.HttpWebResponse]$wex.Response
            $out.Status = [int]$hresp.StatusCode
            foreach ($k in $hresp.Headers.AllKeys) { $out.Headers[$k] = $hresp.Headers[$k] }
            $out.Body = Read-HttpResponseText $hresp
            $out.Reachable = $true
            return $out
        }
        throw
    }
    $out.Status = [int]$resp.StatusCode
    foreach ($k in $resp.Headers.AllKeys) { $out.Headers[$k] = $resp.Headers[$k] }
    $out.Body = Read-HttpResponseText $resp
    $out.Ok = ($out.Status -ge 200 -and $out.Status -le 299)
    $out.Reachable = $true
    return $out
}

function ConvertTo-ConnectionErrorText {
    # Translates low-level network exceptions into clear user-facing
    # messages (TZ 2.1.4).
    param($Exception, [string]$Url)
    $wex = $Exception
    if ($wex -is [System.Net.WebException]) {
        switch ([string]$wex.Status) {
            'ConnectFailure' {
                return ('Cannot connect to the router at ' + $Url + '. Check the IP/host and port. If the web UI works only over HTTPS, enable the HTTPS checkbox.')
            }
            'NameResolutionFailure' {
                return ('Host not found: ' + $Url + '. Check the router IP or KeenDNS name.')
            }
            'Timeout' {
                return ('Connection timeout to ' + $Url + '. The router does not respond.')
            }
            'TrustFailure' {
                return ('HTTPS certificate trust error at ' + $Url + '.')
            }
            'SecureChannelFailure' {
                return ('Cannot establish an HTTPS connection to ' + $Url + '. Try unchecking HTTPS (plain HTTP).')
            }
            'ProtocolError' {
                return ('Unexpected HTTP response from ' + $Url + '.')
            }
            default {
                return ('Network error while contacting ' + $Url + ': ' + $wex.Message)
            }
        }
    }
    return ('Connection error: ' + $Exception.Message)
}

function Invoke-RciCommand {
    # Sends one RCI command (hashtable that mirrors CLI syntax) and returns
    # the parsed JSON response. RCI reports command errors inside the body:
    # {"status":[{"status":"error","message":"..."}]}.
    param($Session, $Command, [int]$TimeoutSec = 30)
    $resp = Invoke-HttpJson -Session $Session -Method 'POST' -Path '/rci/' -BodyObject $Command -TimeoutSec $TimeoutSec
    if ($resp.Status -eq 401) {
        throw 'RCI session expired or access denied (HTTP 401). Please reconnect to the router.'
    }
    if (-not $resp.Ok) {
        throw ('RCI API returned HTTP ' + $resp.Status)
    }
    $json = $null
    try {
        $json = ConvertFrom-Json $resp.Body
    } catch {
        throw ('Cannot parse RCI JSON response: ' + $_.Exception.Message)
    }
    if ($json -is [System.Management.Automation.PSCustomObject] -and $json.PSObject.Properties['status']) {
        $st = $json.PSObject.Properties['status'].Value
        if ($st -is [System.Array] -and $st.Count -gt 0) {
            $first = $st[0]
            $stVal = $first.PSObject.Properties['status'].Value
            $msg = $first.PSObject.Properties['message'].Value
            if ($stVal -eq 'error') { throw ('RCI error: ' + $msg) }
        }
    }
    return $json
}

function Get-RouterInfoText {
    # Builds a human-readable "model - KeeneticOS x.y" line from show/version.
    param($VersionJson)
    try {
        $v = $null
        if ($VersionJson -is [System.Management.Automation.PSCustomObject] -and $VersionJson.PSObject.Properties['version']) {
            $v = $VersionJson.PSObject.Properties['version'].Value
        } else {
            $v = $VersionJson
        }
        if ($null -ne $v -and $v -is [System.Management.Automation.PSCustomObject]) {
            $parts = @()
            foreach ($key in @('title', 'model', 'platform', 'name')) {
                $p = $v.PSObject.Properties[$key]
                if ($p) { $parts += ([string]$p.Value) }
            }
            $verStr = ''
            foreach ($key in @('version', 'release', 'firmware')) {
                $p = $v.PSObject.Properties[$key]
                if ($p) { $verStr = [string]$p.Value; break }
            }
            $info = ($parts -join ' ').Trim()
            if ($verStr) {
                if ($info) { return ($info + ' - KeeneticOS ' + $verStr) }
                return ('KeeneticOS ' + $verStr)
            }
            if ($info) { return $info }
        }
    } catch { }
    return 'Keenetic (version not detected)'
}

function Get-OrAddGroup {
    # Returns (creating if needed) a group record in the groups table.
    # "Description" holds the friendly list name entered by the user in the
    # KeeneticOS web UI (stored as the group description in the router
    # configuration); "Name" is the internal object-group identifier
    # (e.g. "domain-list1") used by the CLI and the RCI API.
    param($Table, [string]$Name)
    if (-not $Table.ContainsKey($Name)) {
        $Table[$Name] = @{
            Name = $Name
            Description = ''
            Includes = (New-Object System.Collections.Generic.List[string])
            Excludes = (New-Object System.Collections.Generic.List[string])
            Bindings = (New-Object System.Collections.Generic.List[string])
        }
    }
    return $Table[$Name]
}

function Parse-ConfigGroups {
    # Extracts "object-group fqdn" blocks (include/exclude entries) and
    # "dns-proxy route object-group" bindings from running-config lines.
    # This is the authoritative source: it works on all KeeneticOS versions
    # and shows exactly what the router has, including IP/CIDR entries.
    param($Lines, $Table)
    $current = $null
    foreach ($raw in $Lines) {
        if ($null -eq $raw) { continue }
        $t = ([string]$raw).Trim()
        if ($t.Length -eq 0) { continue }
        if ($t -match '^object-group\s+fqdn\s+(\S+)') {
            $current = Get-OrAddGroup -Table $Table -Name $Matches[1]
            continue
        }
        if ($t -match '^dns-proxy\s+route\s+object-group\s+(\S+)\s+(.+)$') {
            $g = Get-OrAddGroup -Table $Table -Name $Matches[1]
            if (-not $g.Bindings.Contains($Matches[2].Trim())) {
                [void]$g.Bindings.Add($Matches[2].Trim())
            }
            continue
        }
        if ($null -ne $current) {
            if ($t -match '^description\s+(.*)$') {
                # Friendly name of the list as entered in the web UI. The text
                # may contain spaces; strip one pair of surrounding quotes.
                $d = $Matches[1].Trim()
                if ($d.Length -ge 2 -and (($d[0] -eq '"' -and $d[$d.Length - 1] -eq '"') -or ($d[0] -eq "'" -and $d[$d.Length - 1] -eq "'"))) {
                    $d = $d.Substring(1, $d.Length - 2).Trim()
                }
                if ($current.Description.Length -eq 0) { $current.Description = $d }
                continue
            }
            if ($t -match '^include\s+(\S+)') {
                $e = $Matches[1]
                if (-not $current.Includes.Contains($e)) { [void]$current.Includes.Add($e) }
                continue
            }
            if ($t -match '^exclude\s+(\S+)') {
                $e = $Matches[1]
                if (-not $current.Excludes.Contains($e)) { [void]$current.Excludes.Add($e) }
                continue
            }
            if ($t -eq '!') { $current = $null; continue }
        }
    }
}

function ConvertTo-ConfigLines {
    # Normalizes the response of "show running-config" into a flat list of
    # CLI text lines. The endpoint may return an array of strings, a plain
    # string, or an object wrapping an array - all shapes are handled.
    param($Json)
    $lines = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Json) { return $lines }
    if ($Json -is [string]) {
        foreach ($l in ($Json -split "`r?`n")) { [void]$lines.Add($l) }
        return $lines
    }
    if ($Json -is [System.Collections.IEnumerable]) {
        foreach ($it in $Json) {
            if ($it -is [string]) {
                [void]$lines.Add($it)
            } else {
                $sub = ConvertTo-ConfigLines -Json $it
                foreach ($s in $sub) { [void]$lines.Add($s) }
            }
        }
        return $lines
    }
    if ($Json -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Json.PSObject.Properties) {
            $sub = ConvertTo-ConfigLines -Json $p.Value
            foreach ($s in $sub) { [void]$lines.Add($s) }
        }
    }
    return $lines
}

function ConvertTo-EntryStringList {
    # Flattens a JSON value into a list of entry strings (strings, or objects
    # holding the entry in a known field).
    param($Value)
    $list = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Value) { return $list }
    if ($Value -is [string]) { [void]$list.Add($Value); return $list }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) {
            if ($null -eq $item) { continue }
            if ($item -is [string]) { [void]$list.Add($item); continue }
            if ($item -is [System.Collections.IDictionary]) {
                foreach ($key in @('fqdn', 'address', 'value', 'domain', 'entry')) {
                    if ($item.Contains($key) -and $item[$key] -is [string]) { [void]$list.Add($item[$key]); break }
                }
                continue
            }
            if ($item -is [System.Management.Automation.PSCustomObject]) {
                foreach ($key in @('fqdn', 'address', 'value', 'domain', 'entry')) {
                    $p = $item.PSObject.Properties[$key]
                    if ($p -and $p.Value -is [string]) { [void]$list.Add($p.Value); break }
                }
            }
        }
    }
    return $list
}

function Add-StructuredGroup {
    # Merges one structured FQDN object group (from show object-group fqdn)
    # into the groups table. Entries are syntax-checked before being added.
    param($H, $Table)
    if (-not ($H.ContainsKey('name'))) { return }
    $name = $H['name']
    if (-not ($name -is [string]) -or $name.Length -eq 0) { return }
    $structDesc = ''
    if ($H.ContainsKey('description') -and $H['description'] -is [string]) { $structDesc = $H['description'].Trim() }
    $entries = $null
    foreach ($key in @('fqdn', 'include', 'includes', 'entries', 'addresses', 'address', 'domains', 'domain', 'items', 'values')) {
        if ($H.ContainsKey($key)) {
            $cand = ConvertTo-EntryStringList $H[$key]
            if ($cand.Count -gt 0) { $entries = $cand; break }
        }
    }
    if ($null -eq $entries) { return }
    $g = Get-OrAddGroup -Table $Table -Name $name
    if ($g.Description.Length -eq 0 -and $structDesc.Length -gt 0) { $g.Description = $structDesc }
    foreach ($e in $entries) {
        if ((Get-EntryKind ([string]$e)) -ne 'Unknown') {
            if (-not $g.Includes.Contains([string]$e)) { [void]$g.Includes.Add([string]$e) }
        }
    }
    if ($H.ContainsKey('exclude')) {
        foreach ($e in (ConvertTo-EntryStringList $H['exclude'])) {
            if (-not $g.Excludes.Contains([string]$e)) { [void]$g.Excludes.Add([string]$e) }
        }
    }
}

function Find-GroupsInJson {
    # Walks an arbitrary JSON tree and merges every node that looks like an
    # FQDN object group (has "name" plus an entry list). The structured
    # response shape is not documented, so the parser is tolerant; the
    # running-config parse remains the authoritative source.
    param($Node, $Table)
    if ($null -eq $Node) { return }
    if ($Node -is [System.Collections.IDictionary]) {
        Add-StructuredGroup -H $Node -Table $Table
        foreach ($v in $Node.Values) { Find-GroupsInJson -Node $v -Table $Table }
        return
    }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $Node.PSObject.Properties) { $h[$p.Name] = $p.Value }
        Add-StructuredGroup -H $h -Table $Table
        foreach ($v in $h.Values) { Find-GroupsInJson -Node $v -Table $Table }
        return
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        foreach ($item in $Node) { Find-GroupsInJson -Node $item -Table $Table }
    }
}

function Get-KeeneticLists {
    # Downloads all domain name lists used by DNS-based routes (TZ 2.1.3).
    # Source 1 (authoritative): "show running-config" parsed for
    # object-group fqdn blocks and dns-proxy route bindings.
    # Source 2 (extra, merged): structured "show object-group fqdn".
    # Returns an array of @{ Name; Includes; Excludes; Bindings }.
    param($Session)
    $table = @{}

    # --- Source 1: running-config (authoritative) ---
    $rcLines = New-Object System.Collections.Generic.List[string]
    try {
        $rc = Invoke-RciCommand -Session $Session -Command @{ show = @{ 'running-config' = @{} } } -TimeoutSec 60
        foreach ($l in (ConvertTo-ConfigLines -Json $rc)) { [void]$rcLines.Add($l) }
        if ($rcLines.Count -eq 0) {
            # Fallback transport: GET /rci/show/running-config
            $resp = Invoke-HttpJson -Session $Session -Method 'GET' -Path '/rci/show/running-config' -BodyObject $null -TimeoutSec 60
            if ($resp.Ok) {
                $gj = $null
                try { $gj = ConvertFrom-Json $resp.Body } catch { }
                if ($null -ne $gj) {
                    foreach ($l in (ConvertTo-ConfigLines -Json $gj)) { [void]$rcLines.Add($l) }
                }
            }
        }
    } catch {
        Write-Log ('Failed to retrieve running-config: ' + $_.Exception.Message) 'WARN'
    }
    if ($rcLines.Count -gt 0) {
        Parse-ConfigGroups -Lines $rcLines -Table $table
    } else {
        Write-Log 'running-config is empty or unavailable.' 'WARN'
    }

    # --- Source 2: structured show object-group fqdn (KeeneticOS 4.3+) ---
    try {
        $og = Invoke-RciCommand -Session $Session -Command @{ show = @{ 'object-group' = @{ fqdn = @{} } } } -TimeoutSec 20
        Find-GroupsInJson -Node $og -Table $table
    } catch {
        Write-Log ('show object-group fqdn is unavailable: ' + $_.Exception.Message) 'DEBUG'
    }

    if ($table.Count -eq 0) {
        throw 'No domain name lists (object-group fqdn) found on the router. Make sure the "DNS-based routes" feature is configured in KeeneticOS 5.1+.'
    }
    $list = @()
    foreach ($name in $table.Keys) { $list += $table[$name] }
    # Sort by the friendly name (description) so the UI shows the same order
    # the user knows from the KeeneticOS web UI.
    $list = @($list | Sort-Object -Property @{ Expression = { Get-ListDisplayName $_ } })
    $totalEntries = 0
    foreach ($g in $list) { $totalEntries += $g.Includes.Count }
    Write-Log ('Downloaded lists: {0} ({1} entries total).' -f $list.Count, $totalEntries) 'OK'
    return $list
}

function Get-EndpointHostPort {
    # Returns "host:port" of a base URL for the TLS allow-list (lowercase
    # host; 443 when the URL carries no explicit port).
    param([string]$BaseUrl)
    try {
        $uri = [Uri]$BaseUrl
        $port = $uri.Port
        if ($port -le 0) { $port = 443 }
        return ($uri.Host.ToLowerInvariant() + ':' + $port)
    } catch {
        return ''
    }
}

function Enable-RouterTlsBypass {
    # Relaxes HTTPS certificate validation for ONE router endpoint only
    # (KeeneticOS serves a self-signed certificate) and logs a WARN so the
    # relaxation is visible in the journal (TZ 4.3). The allow-list lives in
    # AppDomain data (process-wide static storage), so the callback works
    # from any runspace and stays fail-closed for every other host: future
    # HTTPS requests to other servers (update checks, etc.) keep full
    # certificate validation. The callback is never registered globally as
    # an unconditional "accept everything" (that was removed in 1.2.0).
    param([string]$BaseUrl)
    $hp = Get-EndpointHostPort -BaseUrl $BaseUrl
    if ($hp.Length -eq 0) { return }
    try {
        $hosts = [System.AppDomain]::CurrentDomain.GetData('KeeneticDnsCleaner.TlsBypassHosts')
        if ($null -eq $hosts) {
            $hosts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            [System.AppDomain]::CurrentDomain.SetData('KeeneticDnsCleaner.TlsBypassHosts', $hosts)
        }
        if ($hosts.Add($hp)) {
            Write-Log ('HTTPS certificate validation disabled for the router session only (endpoint ' + $hp + ', self-signed certificate); all other hosts remain fully validated.') 'WARN'
        }
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
            param($sender, $certificate, $chain, $sslPolicyErrors)
            if ($sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None) { return $true }
            try {
                # $sender is the HttpWebRequest performing this TLS handshake;
                # accept the broken certificate ONLY for allowed router
                # endpoints, fail closed for everything else.
                $req = $sender -as [System.Net.HttpWebRequest]
                if ($null -eq $req) { return $false }
                $uri = $req.RequestUri
                $hosts = [System.AppDomain]::CurrentDomain.GetData('KeeneticDnsCleaner.TlsBypassHosts')
                if ($null -eq $hosts) { return $false }
                return $hosts.Contains(($uri.Host.ToLowerInvariant() + ':' + $uri.Port))
            } catch {
                return $false
            }
        }
    } catch {
        Write-Log ('Could not install the scoped HTTPS certificate policy: ' + $_.Exception.Message) 'WARN'
    }
}

function Connect-KeeneticRouter {
    # Establishes an authenticated session with the router (TZ 2.1.1-2.1.4).
    # The password is used in memory only and never persisted (TZ 4.4).
    param([string]$RouterHost, [int]$RciPort, [bool]$UseHttps, [string]$RciLogin, [string]$RciPassword)

    $scheme = 'http'
    if ($UseHttps) { $scheme = 'https' }
    $session = @{
        BaseUrl = ('{0}://{1}:{2}' -f $scheme, $RouterHost, $RciPort)
        Cookies = New-Object System.Net.CookieContainer
        BasicAuth = $null
        RouterInfo = ''
    }
    if ($UseHttps) {
        # KeeneticOS serves HTTPS with a self-signed certificate. Certificate
        # errors are tolerated ONLY for this router endpoint (see
        # Enable-RouterTlsBypass): any other HTTPS host of this process keeps
        # full validation, and the relaxation is logged as a warning.
        Enable-RouterTlsBypass -BaseUrl $session.BaseUrl
    }
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    } catch { }

    Write-Log ('Connecting to ' + $session.BaseUrl + ' ...') 'INFO'

    # --- Step 1: probe the authentication endpoint ---
    $probe = $null
    try {
        $probe = Invoke-HttpJson -Session $session -Method 'GET' -Path '/auth' -BodyObject $null -TimeoutSec 12
    } catch {
        throw (ConvertTo-ConnectionErrorText -Exception $_.Exception -Url $session.BaseUrl)
    }
    if (-not $probe.Reachable) {
        throw ('Router unreachable: ' + $session.BaseUrl)
    }

    if ($probe.Status -eq 401 -and $probe.Headers.ContainsKey('X-NDM-Challenge')) {
        # --- Step 2a: standard challenge-response authentication ---
        $realm = ''
        if ($probe.Headers.ContainsKey('X-NDM-Realm')) { $realm = $probe.Headers['X-NDM-Realm'] }
        $challenge = $probe.Headers['X-NDM-Challenge']
        $md5 = [System.Security.Cryptography.MD5]::Create()
        $md5Hex = ([System.BitConverter]::ToString($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($RciLogin + ':' + $realm + ':' + $RciPassword))))).Replace('-', '').ToLowerInvariant()
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $shaHex = ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($challenge + $md5Hex))))).Replace('-', '').ToLowerInvariant()
        $auth = $null
        try {
            $auth = Invoke-HttpJson -Session $session -Method 'POST' -Path '/auth' -BodyObject @{ login = $RciLogin; password = $shaHex } -TimeoutSec 12
        } catch {
            throw (ConvertTo-ConnectionErrorText -Exception $_.Exception -Url $session.BaseUrl)
        }
        if ($auth.Status -eq 200) {
            Write-Log 'Authentication via /auth challenge-response succeeded.' 'OK'
        } elseif ($auth.Status -eq 401 -or $auth.Status -eq 403) {
            throw 'Wrong administrator login or password.'
        } else {
            throw ('Authentication failed: HTTP ' + $auth.Status)
        }
    } elseif ($probe.Status -ge 200 -and $probe.Status -le 299) {
        Write-Log 'Auth endpoint already reports an active session.' 'DEBUG'
    } else {
        # --- Step 2b: fallback to HTTP Basic authentication ---
        $pair = $RciLogin + ':' + $RciPassword
        $b64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pair))
        $session.BasicAuth = 'Basic ' + $b64
        Write-Log 'Auth challenge flow unavailable; using HTTP Basic authentication.' 'DEBUG'
    }

    # --- Step 3: verify RCI API access and read the router version ---
    try {
        $ver = Invoke-RciCommand -Session $session -Command @{ show = @{ version = @{} } } -TimeoutSec 15
        $session.RouterInfo = Get-RouterInfoText -VersionJson $ver
    } catch {
        if ($probe.Status -eq 401) {
            throw 'Wrong administrator login or password (RCI API denied access).'
        }
        throw ('RCI API is unavailable or returned an error: ' + $_.Exception.Message)
    }
    Write-Log ('Connected: ' + $session.RouterInfo) 'OK'
    return $session
}

# =====================================================================
# Region: Built-in demo lists (acceptance criteria TZ 6.1-6.5, no router)
# =====================================================================

function New-DemoGroups {
    # Returns the demo lists used by the "Demo" button and by the self-test.
    # Each list exercises one class of problems from the technical
    # specification. The naming mirrors a real KeeneticOS 5.1+ router: the
    # internal object-group name is "domain-listN" and the friendly name
    # entered in the web UI is stored as the group description.
    $g1 = @{
        Name = 'domain-list1'
        Description = 'Basic Test'
        Includes = @(
            'domain.com',                                  # parent domain (TZ 6.2)
            'www.domain.com',                              # redundant subdomain (TZ 6.2)
            'api.domain.com',                              # redundant subdomain
            'sub.domain.com',                              # redundant subdomain
            'DOMAIN.COM',                                  # case-insensitive duplicate (TZ 3.5)
            'Example.COM',                                 # normalizes to example.com
            'https://www.cloudflare.com/path?q=1',         # protocol + path garbage (TZ 3.3)
            'not-a-real-domain-12345.test',                # dead domain (TZ 6.3)
            'example.org',                                 # alive
            'one.one.one.one'                              # alive
        )
        Excludes = @('ads.domain.com')
        Bindings = @('Auto')
    }
    $g2 = @{
        Name = 'domain-list2'
        Description = 'Multi-Level Zones'
        Includes = @(
            'co.uk',                                       # public suffix: must not swallow domain.co.uk (TZ 2.2.2)
            'domain.co.uk',                                # registrable domain, kept
            'www.domain.co.uk',                            # redundant under domain.co.uk
            'news.domain.co.uk',                           # redundant under domain.co.uk
            'www.bbc.co.uk'                                # parent bbc.co.uk is not in the list, kept
        )
        Excludes = @('ads.domain.co.uk')
        Bindings = @()
    }
    $g3 = @{
        Name = 'domain-list3'
        Description = 'Wildcards And Junk'
        Includes = @(
            '*.wild.example.com',                          # forbidden "*" (TZ 3.2)
            'my site.com',                                 # space - invalid
            '_dmarc.example.com',                          # underscore - invalid
            'http://www.youtube.com/watch?v=x',            # protocol + path garbage
            '*.bad',                                       # forbidden "*"
            'wikipedia.org'                                # alive
        )
        Excludes = @()
        Bindings = @()
    }
    $g4 = @{
        Name = 'domain-list4'
        Description = 'IP Lists'
        Includes = @(
            '192.168.1.1',                                 # exact duplicate below (TZ 2.2.5)
            '192.168.1.1',                                 # duplicate
            '192.168.1.0/24',                              # wider subnet covering 192.168.1.1
            '10.0.0.0/8',                                  # wider subnet covering 10.1.2.3
            '10.1.2.3',                                    # covered by 10.0.0.0/8
            '8.8.8.8',                                     # kept
            '2001:db8::/32',                               # wider subnet covering 2001:db8::1
            '2001:db8::1',                                 # covered
            'fe80::1',                                     # kept (link-local)
            '300.1.2.3',                                   # invalid IPv4
            '1234::5678::90',                              # invalid IPv6
            '::1'                                          # kept (loopback)
        )
        Excludes = @()
        Bindings = @()
    }
    return @($g1, $g2, $g3, $g4)
}

# =====================================================================
# Region: Self-test (acceptance criteria TZ 6.1-6.5, headless)
# =====================================================================

function Invoke-SelfTest {
    # Headless verification of the core logic. No GUI, no router needed.
    # DNS-dependent tests are skipped automatically when the sandbox has no
    # internet access. Returns the number of failed assertions.
    $tmpLog = Join-Path ([System.IO.Path]::GetTempPath()) ('keenetic_dns_cleaner_selftest_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log')
    Initialize-LogContext -Console $true -LogFile $tmpLog
    $Script:SelfTestFails = 0

    function Assert-True {
        param([string]$Name, [bool]$Condition, [string]$Details = '')
        if ($Condition) {
            Write-Log ('PASS: ' + $Name) 'OK'
        } else {
            $Script:SelfTestFails++
            if ($Details) { Write-Log ('FAIL: ' + $Name + ' -- ' + $Details) 'ERROR' }
            else { Write-Log ('FAIL: ' + $Name) 'ERROR' }
        }
    }

    Write-Log ('=== SelfTest started. Log file: ' + $tmpLog + ' ===') 'INFO'

    $optsStd = @{ RemoveWildcard = $true; IpContainment = $true; RemoveDead = $true }

    # ---------------- T1: entry classification ----------------
    Write-Log '--- T1: entry kind classification ---' 'INFO'
    Assert-True 'T1 example.com -> Domain' ((Get-EntryKind 'example.com') -eq 'Domain')
    Assert-True 'T1 192.168.1.1 -> IPv4' ((Get-EntryKind '192.168.1.1') -eq 'IPv4')
    Assert-True 'T1 192.168.1.0/24 -> IPv4/CIDR' ((Get-EntryKind '192.168.1.0/24') -eq 'IPv4/CIDR')
    Assert-True 'T1 2001:db8::1 -> IPv6' ((Get-EntryKind '2001:db8::1') -eq 'IPv6')
    Assert-True 'T1 2001:db8::/32 -> IPv6/CIDR' ((Get-EntryKind '2001:db8::/32') -eq 'IPv6/CIDR')
    Assert-True 'T1 "not a domain" -> Unknown' ((Get-EntryKind 'not a domain') -eq 'Unknown')
    Assert-True 'T1 300.1.2.3 -> Unknown' ((Get-EntryKind '300.1.2.3') -eq 'Unknown')
    Assert-True 'T1 1234::5678::90 -> Unknown' ((Get-EntryKind '1234::5678::90') -eq 'Unknown')
    Assert-True 'T1 a..b.com -> Unknown' ((Get-EntryKind 'a..b.com') -eq 'Unknown')
    Assert-True 'T1 -bad.com -> Unknown' ((Get-EntryKind '-bad.com') -eq 'Unknown')

    # ---------------- T2: normalization ----------------
    Write-Log '--- T2: normalization of raw entries ---' 'INFO'
    $n = ConvertTo-NormalizedEntry -Raw 'https://WWW.Example.com/path?q=1'
    Assert-True 'T2 protocol+path+case -> www.example.com' ($n.Ok -and $n.Value -eq 'www.example.com')
    $n = ConvertTo-NormalizedEntry -Raw 'http://example.com'
    Assert-True 'T2 http:// stripped' ($n.Ok -and $n.Value -eq 'example.com')
    $n = ConvertTo-NormalizedEntry -Raw '*.bad.example'
    Assert-True 'T2 wildcard flagged' ((-not $n.Ok) -and $n.ContainsWildcard)
    $n = ConvertTo-NormalizedEntry -Raw 'example.com.'
    Assert-True 'T2 trailing dot stripped' ($n.Ok -and $n.Value -eq 'example.com')
    $n = ConvertTo-NormalizedEntry -Raw '"quoted.com"'
    Assert-True 'T2 quotes stripped' ($n.Ok -and $n.Value -eq 'quoted.com')
    $n = ConvertTo-NormalizedEntry -Raw '10.0.0.1/'
    Assert-True 'T2 IP with trailing slash kept as IPv4' ($n.Ok -and $n.Value -eq '10.0.0.1' -and $n.Kind -eq 'IPv4')
    $n = ConvertTo-NormalizedEntry -Raw '192.168.1.1:8080'
    Assert-True 'T2 IP with port kept as IPv4' ($n.Ok -and $n.Value -eq '192.168.1.1' -and $n.Kind -eq 'IPv4')
    $n = ConvertTo-NormalizedEntry -Raw 'domain_with_underscore.com'
    Assert-True 'T2 underscore rejected' ((-not $n.Ok))
    $n = ConvertTo-NormalizedEntry -Raw 'my site.com'
    Assert-True 'T2 space rejected' ((-not $n.Ok))
    $n = ConvertTo-NormalizedEntry -Raw 'a..b.com'
    Assert-True 'T2 consecutive dots rejected' ((-not $n.Ok))
    $n = ConvertTo-NormalizedEntry -Raw '1.2.3.4.5'
    Assert-True 'T2 numeric TLD rejected' ((-not $n.Ok))
    $idnRaw = [string]::Join('', @([char]0x043F, [char]0x0440, [char]0x0438, [char]0x043C, [char]0x0435, [char]0x0440, [char]0x002E, [char]0x0440, [char]0x0444))
    $n = ConvertTo-NormalizedEntry -Raw $idnRaw
    Assert-True 'T2 IDN (Cyrillic) -> punycode' ($n.Ok -and $n.Value -eq 'xn--e1afmkfd.xn--p1ai')

    # ---------------- T3: redundancy (TZ 2.2.2, 3.1, 6.2) ----------------
    Write-Log '--- T3: redundancy against parent domains ---' 'INFO'
    $red = Find-RedundantDomains -Domains @('domain.com', 'www.domain.com', 'api.domain.com', 'sub.domain.com', 'notdomain.com', 'example.org')
    Assert-True 'T3 6.2 www.domain.com covered by domain.com' ($red.ContainsKey('www.domain.com') -and $red['www.domain.com'] -eq 'domain.com')
    Assert-True 'T3 api.domain.com covered' ($red.ContainsKey('api.domain.com'))
    Assert-True 'T3 sub.domain.com covered' ($red.ContainsKey('sub.domain.com'))
    Assert-True 'T3 notdomain.com NOT covered (dot-boundary check)' (-not $red.ContainsKey('notdomain.com'))
    Assert-True 'T3 parent domain.com NOT marked redundant' (-not $red.ContainsKey('domain.com'))
    Assert-True 'T3 example.org NOT covered' (-not $red.ContainsKey('example.org'))
    $red2 = Find-RedundantDomains -Domains @('co.uk', 'domain.co.uk', 'www.domain.co.uk')
    Assert-True 'T3 2.2.2 www.domain.co.uk covered by domain.co.uk' ($red2.ContainsKey('www.domain.co.uk') -and $red2['www.domain.co.uk'] -eq 'domain.co.uk')
    Assert-True 'T3 2.2.2 domain.co.uk NOT covered by public suffix co.uk' (-not $red2.ContainsKey('domain.co.uk'))
    $red3 = Find-RedundantDomains -Domains @('b.com', 'a.b.com', 'x.a.b.com')
    Assert-True 'T3 chain: x.a.b.com covered' ($red3.ContainsKey('x.a.b.com'))
    Assert-True 'T3 chain: a.b.com covered by b.com' ($red3.ContainsKey('a.b.com'))

    # ---------------- T4: IP entries (TZ 2.2.5) ----------------
    Write-Log '--- T4: IP/CIDR duplicates and containment ---' 'INFO'
    $demo = New-DemoGroups
    $g4 = @($demo | Where-Object { $_.Description -eq 'IP Lists' })[0]
    $a4 = Invoke-ListAnalysis -Group $g4 -Options $optsStd
    Assert-True 'T4 duplicates counted (192.168.1.1 twice)' ($a4.Stats.Duplicates -eq 1)
    Assert-True 'T4 invalid entries counted (300.1.2.3, 1234::5678::90)' ($a4.Stats.Invalid -eq 2)
    Assert-True 'T4 covered IPs counted (192.168.1.1, 10.1.2.3, 2001:db8::1)' ($a4.Stats.CoveredIp -eq 3)
    $keptVals = @($a4.Records | Where-Object { $_.Status -eq 'Kept' } | ForEach-Object { [string]$_.Value })
    Assert-True 'T4 kept count = 6' ($keptVals.Count -eq 6)
    Assert-True 'T4 8.8.8.8 kept' ($keptVals -contains '8.8.8.8')
    Assert-True 'T4 2001:db8::/32 kept' ($keptVals -contains '2001:db8::/32')
    Assert-True 'T4 ::1 kept' ($keptVals -contains '::1')
    Assert-True 'T4 10.1.2.3 removed as covered' (-not ($keptVals -contains '10.1.2.3'))

    # ---------------- T5: running-config parser (TZ 6.1) ----------------
    Write-Log '--- T5: running-config parser ---' 'INFO'
    $mock = @'
object-group fqdn Streaming
    description My Streaming List
    include youtube.com
    include https://junk.example.com/path
    include 10.0.0.0/24
    exclude ads.youtube.com
!
object-group fqdn Second
    include one.one.one.one
!
dns-proxy route object-group Streaming Auto WireGuard0
'@
    $tbl = @{}
    Parse-ConfigGroups -Lines ($mock -split "`r?`n") -Table $tbl
    Assert-True 'T5 two groups parsed' ($tbl.Count -eq 2)
    Assert-True 'T5 Streaming includes = 3' ($tbl['Streaming'].Includes.Count -eq 3)
    Assert-True 'T5 description captured' ($tbl['Streaming'].Description -eq 'My Streaming List')
    Assert-True 'T5 display name uses description' ((Get-ListDisplayName -Group $tbl['Streaming']) -eq 'My Streaming List')
    Assert-True 'T5 display name falls back to internal' ((Get-ListDisplayName -Group $tbl['Second']) -eq 'Second')
    Assert-True 'T5 exclude entry captured' ($tbl['Streaming'].Excludes.Count -eq 1 -and $tbl['Streaming'].Excludes[0] -eq 'ads.youtube.com')
    Assert-True 'T5 dns-proxy route binding captured' ($tbl['Streaming'].Bindings.Count -eq 1 -and $tbl['Streaming'].Bindings[0] -eq 'Auto WireGuard0')
    Assert-True 'T5 second group has 1 include' ($tbl['Second'].Includes.Count -eq 1)

    # ---------------- T6-T7: DNS checks and end-to-end (need internet) ----------------
    Write-Log '--- T6/T7: DNS resolvability and end-to-end pipeline ---' 'INFO'
    $netOk = $false
    try {
        $probeTable = @{}
        $probe = Invoke-DnsQuery -UdpTable $probeTable -Server '8.8.8.8' -Name 'example.com' -QType 1 -TimeoutMs 3000
        foreach ($c in $probeTable.Values) { try { $c.Close() } catch { } }
        $netOk = ($probe.Valid -and $probe.Addresses.Count -gt 0)
    } catch { $netOk = $false }
    if (-not $netOk) {
        Write-Log 'T6/T7 SKIPPED: no internet access to public DNS servers from this machine.' 'WARN'
    } else {
        $nullSync = @{ Cancel = $false }
        $rAlive = Test-DomainResolvable -Domain 'example.com' -Servers @('8.8.8.8', '1.1.1.1') -TimeoutMs 3000 -Attempts 2 -Sync $nullSync
        Assert-True 'T6 example.com alive (A record, verdict Alive)' ($rAlive.Verdict -eq 'Alive' -and $rAlive.Alive -and $rAlive.Reason -eq 'A record')
        $rDead = Test-DomainResolvable -Domain 'not-a-real-domain-12345.test' -Servers @('8.8.8.8', '1.1.1.1') -TimeoutMs 3000 -Attempts 2 -Sync $nullSync
        Assert-True 'T6 6.3 not-a-real-domain-12345.test dead (NXDOMAIN from all servers)' ($rDead.Verdict -eq 'Dead' -and $rDead.Reason -like '*NXDOMAIN*')
        $rNs = Test-DomainResolvable -Domain 'co.uk' -Servers @('8.8.8.8') -TimeoutMs 3000 -Attempts 1 -Sync $nullSync
        Assert-True 'T6 co.uk alive via NS record' ($rNs.Verdict -eq 'Alive')

        # End-to-end on the first demo list: analysis -> DNS -> finalize -> files.
        $g1 = @($demo | Where-Object { $_.Description -eq 'Basic Test' })[0]
        $a1 = Invoke-ListAnalysis -Group $g1 -Options $optsStd
        Assert-True 'T7 raw entries = 10' ($a1.Stats.Raw -eq 10)
        Assert-True 'T7 duplicates = 1 (DOMAIN.COM)' ($a1.Stats.Duplicates -eq 1)
        Assert-True 'T7 redundant = 3 (www/api/sub.domain.com)' ($a1.Stats.Redundant -eq 3)
        $cfRec = @($a1.Records | Where-Object { [string]$_.Raw -eq 'https://www.cloudflare.com/path?q=1' })[0]
        Assert-True 'T7 URL entry normalized and kept' ($cfRec.Status -eq 'Kept' -and [string]$cfRec.Value -eq 'www.cloudflare.com')

        $domains = [string[]]@($a1.Records | Where-Object { $_.Status -eq 'Kept' -and $_.Kind -eq 'Domain' } | ForEach-Object { [string]$_.Value })
        $syncT = [hashtable]::Synchronized(@{ Cancel = $false; ProgressCur = 0; ProgressMax = $domains.Count })
        $workerPrelude = Build-Prelude -Names @('Initialize-LogContext', 'Write-Log', 'New-DnsQueryPacket', 'Skip-DnsName', 'Read-DnsName', 'Read-DnsResponse', 'Read-StreamExact', 'New-DnsUdpClient', 'Invoke-DnsQueryUdp', 'Invoke-DnsQueryTcp', 'Invoke-DnsQuery', 'Test-DomainResolvable')
        $dns1 = Invoke-DnsCheckParallel -Items $domains -Servers @('8.8.8.8', '1.1.1.1') -TimeoutMs 3000 -Attempts 2 -Threads 10 -Sync $syncT -Prelude $workerPrelude
        Assert-True 'T7 DNS results returned for all domains' ($dns1.Count -eq $domains.Count)

        $f1 = Complete-ListCheck -Group $g1 -Analysis $a1 -DnsResults $dns1 -Options $optsStd
        $kept1 = $f1.Kept
        Assert-True 'T7 6.2 www.domain.com excluded from cleaned list' (-not ($kept1 -contains 'www.domain.com'))
        Assert-True 'T7 6.2 api.domain.com excluded' (-not ($kept1 -contains 'api.domain.com'))
        Assert-True 'T7 6.2 sub.domain.com excluded' (-not ($kept1 -contains 'sub.domain.com'))
        Assert-True 'T7 6.2 parent domain.com kept' ($kept1 -contains 'domain.com')
        Assert-True 'T7 6.3 dead test-domain excluded' (-not ($kept1 -contains 'not-a-real-domain-12345.test'))
        Assert-True 'T7 3.3 normalized URL kept as www.cloudflare.com' ($kept1 -contains 'www.cloudflare.com')
        Assert-True 'T7 no raw URL kept' ((@($kept1 | Where-Object { $_ -like 'http*' })).Count -eq 0)
        Assert-True 'T7 3.5 duplicate DOMAIN.COM removed (single example.com entry)' ((@($kept1 | Where-Object { $_ -eq 'example.com' })).Count -eq 1)
        Assert-True 'T7 example.org kept' ($kept1 -contains 'example.org')
        Assert-True 'T7 one.one.one.one kept' ($kept1 -contains 'one.one.one.one')
        Assert-True 'T7 6.4 stats sum: removed+kept = raw' (($a1.Stats.Duplicates + $a1.Stats.Redundant + $a1.Stats.Invalid + $a1.Stats.Wildcard + $a1.Stats.Dead + $kept1.Count) -eq $a1.Stats.Raw)
        Assert-True 'T7 report rows = includes + excludes' ($f1.Rows.Count -eq ($g1.Includes.Count + $g1.Excludes.Count))

        # ---------------- T8: cleaned files, deleted entries, CSV report (TZ 6.4) ----------------
        $outTmp = Join-Path ([System.IO.Path]::GetTempPath()) ('kdnc_selftest_files_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
        [void][System.IO.Directory]::CreateDirectory($outTmp)
        $usedBases = @{}
        $fb1 = Get-OutputFileBase -DisplayName 'Basic Test' -InternalName ([string]$g1['Name']) -UsedTable $usedBases
        Assert-True 'T8 file base built from friendly name' ($fb1 -eq 'Basic Test')
        $fb1b = Get-OutputFileBase -DisplayName 'Basic Test' -InternalName 'domain-list9' -UsedTable $usedBases
        Assert-True 'T8 file base collision resolved with internal name' ($fb1b -eq 'Basic Test_domain-list9')
        $p1 = Save-CleanedList -FileBase $fb1 -Entries ([string[]]$kept1.ToArray()) -OutDir $outTmp
        Assert-True 'T8 cleaned file created' (Test-Path $p1)
        Assert-True 'T8 file name has _cleaned.txt suffix' ($p1 -like '*_cleaned.txt')
        $bytes = [System.IO.File]::ReadAllBytes($p1)
        Assert-True 'T8 UTF-8 BOM present' ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $back = [System.IO.File]::ReadAllLines($p1)
        Assert-True 'T8 cleaned file content matches kept entries' ($back.Count -eq $kept1.Count)
        $p3 = Save-DeletedEntries -FileBase $fb1 -DisplayName 'Basic Test' -InternalName ([string]$g1['Name']) -Rows $f1.Rows -OutDir $outTmp
        Assert-True 'T8 deleted-entries file created when entries were removed' (Test-Path $p3)
        Assert-True 'T8 deleted file name has _deleted.txt suffix' ($p3 -like '*_deleted.txt')
        $delBytes = [System.IO.File]::ReadAllBytes($p3)
        Assert-True 'T8 deleted file UTF-8 BOM present' ($delBytes.Length -ge 3 -and $delBytes[0] -eq 0xEF -and $delBytes[1] -eq 0xBB -and $delBytes[2] -eq 0xBF)
        $removedCount = @($f1.Rows | Where-Object { $_['Status'] -eq 'Removed' }).Count
        $delLines = @([System.IO.File]::ReadAllLines($p3) | Where-Object { $_.Length -gt 0 -and -not $_.StartsWith('#') })
        Assert-True 'T8 deleted file row count = removed entries' ($delLines.Count -eq $removedCount -and $removedCount -gt 0)
        $delText = ($delLines -join "`n")
        Assert-True 'T8 deleted file contains redundant entry with reason' ($delText.Contains('www.domain.com') -and $delText.Contains('Redundant entry') -and $delText.Contains('covered by parent domain'))
        Assert-True 'T8 deleted file contains dead domain with reason' ($delText.Contains('not-a-real-domain-12345.test') -and $delText.Contains('Dead domain'))
        Assert-True 'T8 deleted file contains duplicate with reason' ($delText.Contains('Duplicate') -and $delText.Contains('DOMAIN.COM'))
        $p4 = Save-DeletedEntries -FileBase 'Empty List' -DisplayName 'Empty List' -InternalName 'domain-list8' -Rows @(@{ 'Status' = 'Kept'; 'Entry (raw)' = 'a.com'; 'Normalized' = 'a.com'; 'Reason' = ''; 'Details' = '' }) -OutDir $outTmp
        Assert-True 'T8 no deleted file when nothing was removed' ($null -eq $p4 -and -not (Test-Path (Join-Path $outTmp 'Empty List_deleted.txt')))
        $p2 = Save-ReportCsv -Rows $f1.Rows -OutDir $outTmp
        Assert-True 'T8 report.csv created' (Test-Path $p2)
        $csvText = [System.IO.File]::ReadAllText($p2)
        Assert-True 'T8 CSV header present' ($csvText.StartsWith('List;Internal name;Entry (raw);Normalized;Type;Status;Reason;Details'))
        Assert-True 'T8 CSV row count = records + excludes' ((@($csvText -split "`r?`n") | Where-Object { $_.Length -gt 0 }).Count -eq ($f1.Rows.Count + 1))
        Assert-True 'T8 CSV row content has real values' ($csvText.Contains('Basic Test;domain-list1;domain.com;domain.com;Domain;Kept'))
        Assert-True 'T8 CSV contains redundant-entry row' ($csvText.Contains('www.domain.com;www.domain.com;Domain;Removed;Redundant entry'))
        Assert-True 'T8 CSV contains dead-domain row' ($csvText.Contains('not-a-real-domain-12345.test;not-a-real-domain-12345.test;Domain;Removed;Dead domain'))
        Write-Log ('T8 sample files written to ' + $outTmp) 'INFO'
    }

    # ---------------- T9: wildcard option off (TZ 3.2) ----------------
    Write-Log '--- T9: wildcard handling option ---' 'INFO'
    $g3 = @(New-DemoGroups | Where-Object { $_.Description -eq 'Wildcards And Junk' })[0]
    $optsNoWild = @{ RemoveWildcard = $false; IpContainment = $true; RemoveDead = $true }
    $a3 = Invoke-ListAnalysis -Group $g3 -Options $optsNoWild
    $badRec = @($a3.Records | Where-Object { [string]$_.Raw -eq '*.bad' })[0]
    Assert-True 'T9 *.bad kept when option disabled' ($badRec.Status -eq 'Kept' -and $badRec.Kind -eq 'Other')
    $optsWild = @{ RemoveWildcard = $true; IpContainment = $true; RemoveDead = $true }
    $a3w = Invoke-ListAnalysis -Group $g3 -Options $optsWild
    Assert-True 'T9 wildcard removal counted' ($a3w.Stats.Wildcard -eq 2)
    Assert-True 'T9 junk entries counted as invalid' ($a3w.Stats.Invalid -eq 2)
    $spaceRec = @($a3w.Records | Where-Object { [string]$_.Raw -eq 'my site.com' })[0]
    Assert-True 'T9 space entry removed as invalid' ($spaceRec.Status -eq 'Removed' -and $spaceRec.Reason -eq 'Invalid entry')

    # ---------------- T10: worker prelude builds and parses ----------------
    Write-Log '--- T10: runspace prelude ---' 'INFO'
    try {
        $pre = Build-Prelude -Names @('ConvertTo-NormalizedEntry', 'Get-EntryKind', 'Test-FqdnSyntax', 'New-DnsUdpClient', 'Invoke-DnsQueryUdp', 'Invoke-DnsQueryTcp', 'Invoke-DnsQuery', 'Test-DomainResolvable')
        [void][scriptblock]::Create($pre)
        Assert-True 'T10 prelude text parses as PowerShell' $true
    } catch {
        Assert-True 'T10 prelude text parses as PowerShell' $false ($_.Exception.Message)
    }

    # ---------------- T11: DNS query packet ----------------
    Write-Log '--- T11: DNS query packet builder ---' 'INFO'
    $pkt = New-DnsQueryPacket -Name 'example.com' -QType 1 -Id 4242
    Assert-True 'T11 packet id' (((([int]$pkt[0] -shl 8) -bor [int]$pkt[1])) -eq 4242)
    Assert-True 'T11 packet qdcount' (((([int]$pkt[4] -shl 8) -bor [int]$pkt[5])) -eq 1)
    Assert-True 'T11 packet length' ($pkt.Length -eq 29)
    $labelText = [System.Text.Encoding]::ASCII.GetString($pkt, 13, 7)
    Assert-True 'T11 qname label' ($labelText -eq 'example')
    $qtype = ((([int]$pkt[$pkt.Length - 4] -shl 8) -bor [int]$pkt[$pkt.Length - 3]))
    $qclass = ((([int]$pkt[$pkt.Length - 2] -shl 8) -bor [int]$pkt[$pkt.Length - 1]))
    Assert-True 'T11 qtype/qclass' ($qtype -eq 1 -and $qclass -eq 1)

    # ---------------- T12: verdict model, cancellation, reply parsing (no network) ----------------
    Write-Log '--- T12: three-valued verdict, cancellation and reply parsing ---' 'INFO'

    # Cancellation must NOT mark a domain dead: the verdict is Indeterminate
    # and the entry is kept.
    $cancelSync = @{ Cancel = $true }
    $rCan = Test-DomainResolvable -Domain 'example.com' -Servers @('203.0.113.1') -TimeoutMs 100 -Attempts 1 -Sync $cancelSync
    Assert-True 'T12 cancellation -> Indeterminate, not dead' ($rCan.Verdict -eq 'Indeterminate' -and $rCan.Reason -eq 'Cancelled')

    # Complete-ListCheck: Dead (NXDOMAIN) removes; Indeterminate is kept with
    # an explicit note by default and removed only in aggressive mode.
    $gV = @{ Name = 'domain-list90'; Description = 'Verdict Test'; Includes = @('alive.test', 'dead.test', 'timeout.test'); Excludes = @(); Bindings = @() }
    $aV = Invoke-ListAnalysis -Group $gV -Options $optsStd
    $dnsV = @{
        'alive.test' = @{ Verdict = 'Alive'; Alive = $true; Reason = 'A record'; Addresses = @('192.0.2.10') }
        'dead.test' = @{ Verdict = 'Dead'; Alive = $false; Reason = 'NXDOMAIN (domain does not exist)'; Addresses = @() }
        'timeout.test' = @{ Verdict = 'Indeterminate'; Alive = $false; Reason = 'timeout'; Addresses = @() }
    }
    $fKeep = Complete-ListCheck -Group $gV -Analysis $aV -DnsResults $dnsV -Options $optsStd
    Assert-True 'T12 alive kept' ($fKeep.Kept -contains 'alive.test')
    Assert-True 'T12 dead (NXDOMAIN) removed' (-not ($fKeep.Kept -contains 'dead.test'))
    Assert-True 'T12 indeterminate kept by default' ($fKeep.Kept -contains 'timeout.test')
    $rowT = @($fKeep.Rows | Where-Object { [string]$_['Normalized'] -eq 'timeout.test' })[0]
    Assert-True 'T12 indeterminate row kept with note in Details' ($null -ne $rowT -and [string]$rowT['Status'] -eq 'Kept' -and ([string]$rowT['Details']).Contains('DNS: unresolved, kept'))
    Assert-True 'T12 unresolved counted' ($fKeep.Stats.Unresolved -eq 1)
    $optsAggr = @{ RemoveWildcard = $true; IpContainment = $true; RemoveDead = $true; AggressiveDeadRemoval = $true }
    $aV2 = Invoke-ListAnalysis -Group $gV -Options $optsStd
    $fAggr = Complete-ListCheck -Group $gV -Analysis $aV2 -DnsResults $dnsV -Options $optsAggr
    Assert-True 'T12 aggressive mode removes indeterminate' (-not ($fAggr.Kept -contains 'timeout.test'))
    $rowA = @($fAggr.Rows | Where-Object { [string]$_['Normalized'] -eq 'timeout.test' })[0]
    Assert-True 'T12 aggressive removal marked as dead' ($null -ne $rowA -and ([string]$rowA['Reason']).StartsWith('Dead domain'))
    Assert-True 'T12 aggressive dead counted' ($fAggr.Stats.Dead -eq 2)

    # Crafted DNS reply for example.com A (no network needed): checks the
    # question verification (QNAME/QTYPE) and the TC flag detection.
    $resp = [byte[]]@(0x0F, 0xA2, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00) +
    [byte[]]@(0x07) + [System.Text.Encoding]::ASCII.GetBytes('example') +
    [byte[]]@(0x03) + [System.Text.Encoding]::ASCII.GetBytes('com') +
    [byte[]]@(0x00, 0x00, 0x01, 0x00, 0x01) +
    [byte[]]@(0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x04, 93, 184, 216, 34)
    $pr = Read-DnsResponse -Data $resp -ExpectedId 0x0FA2 -ExpectedName 'Example.COM' -ExpectedQType 1
    Assert-True 'T12 reply parsed, question verified (QNAME case-insensitive)' ($pr.Valid -and ($pr.Addresses -contains '93.184.216.34'))
    Assert-True 'T12 reply not truncated' (-not $pr.Truncated)
    $prSpoof = Read-DnsResponse -Data $resp -ExpectedId 0x0FA2 -ExpectedName 'other.com' -ExpectedQType 1
    Assert-True 'T12 spoofed QNAME rejected' (-not $prSpoof.Valid)
    $prType = Read-DnsResponse -Data $resp -ExpectedId 0x0FA2 -ExpectedName 'example.com' -ExpectedQType 28
    Assert-True 'T12 mismatched QTYPE rejected' (-not $prType.Valid)
    $respTc = [byte[]]$resp.Clone()
    $respTc[2] = 0x83   # QR + TC + RD: truncated UDP reply
    $prTc = Read-DnsResponse -Data $respTc -ExpectedId 0x0FA2 -ExpectedName 'example.com' -ExpectedQType 1
    Assert-True 'T12 TC flag detected' ($prTc.Valid -and $prTc.Truncated)
    $off = 29   # answer name is a compression pointer to offset 12
    $nm = Read-DnsName -Data $resp -Offset $off -EndOffset ([ref]$off)
    Assert-True 'T12 compressed name decoded' ($nm -eq 'example.com' -and $off -eq 31)

    Write-Log ('=== SelfTest finished. Failed assertions: ' + $Script:SelfTestFails + ' ===') $(if ($Script:SelfTestFails -gt 0) { 'ERROR' } else { 'OK' })
    return $Script:SelfTestFails
}

# =====================================================================
# Region: WinForms GUI (TZ 1.2, 2.4.2, 6.5)
# =====================================================================

function Show-MainWindow {
    # Builds and shows the main window. Long operations (router connection,
    # list download, DNS check) run in background runspaces; the UI thread
    # only polls a synchronized state object from a timer, so the window
    # never freezes and progress is always visible.
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    # ---- synchronized state shared with background runspaces ----
    $Sync = [hashtable]::Synchronized(@{
            Phase = 'Idle'      # Idle | ConnectDone | ConnectFailed | RefreshDone | Working | Done | Failed
            StatusText = 'Ready'
            ProgressCur = 0
            ProgressMax = 0
            LogQueue = (New-Object System.Collections.Concurrent.ConcurrentQueue[string])
            ResultRows = ([System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)))
            ResultRowsDirty = $false
            Cancel = $false
            Groups = @()
            Session = $null
            RouterInfo = ''
            ErrorText = ''
            LogFile = ''
            OutDirRun = ''
        })
    Initialize-LogContext -Queue $Sync.LogQueue -Console $false -LogFile ''

    $C = @{}
    $BgJobs = New-Object System.Collections.ArrayList

    # ---- small factory helpers ----
    function New-WinLabel {
        param([string]$Text, [int]$X, [int]$Y, [int]$W)
        $l = New-Object System.Windows.Forms.Label
        $l.Text = $Text
        $l.Location = New-Object System.Drawing.Point($X, $Y)
        $l.Width = $W
        $l.AutoSize = $false
        return $l
    }
    function New-WinText {
        param([string]$Text, [int]$X, [int]$Y, [int]$W, [bool]$Secret = $false)
        $t = New-Object System.Windows.Forms.TextBox
        $t.Text = $Text
        $t.Location = New-Object System.Drawing.Point($X, $Y)
        $t.Width = $W
        if ($Secret) { $t.UseSystemPasswordChar = $true }
        return $t
    }
    function New-WinButton {
        param([string]$Text, [int]$X, [int]$Y, [int]$W, [int]$H)
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $Text
        $b.Location = New-Object System.Drawing.Point($X, $Y)
        $b.Width = $W
        $b.Height = $H
        return $b
    }
    function New-WinCheck {
        param([string]$Text, [int]$X, [int]$Y, [int]$W, [bool]$Checked)
        $c = New-Object System.Windows.Forms.CheckBox
        $c.Text = $Text
        $c.Location = New-Object System.Drawing.Point($X, $Y)
        $c.Width = $W
        $c.Checked = $Checked
        return $c
    }

    # ================= top: connection group =================
    $gbConn = New-Object System.Windows.Forms.GroupBox
    $gbConn.Text = 'Router connection (KeeneticOS 5.1+ RCI API)'
    $gbConn.Dock = 'Fill'
    $gbConn.Height = 88

    $C.lblHost = New-WinLabel 'IP / host:' 12 25 66
    $C.txtHost = New-WinText '192.168.1.1' 80 22 130
    $C.lblPort = New-WinLabel 'Port:' 220 25 38
    $C.txtPort = New-WinText '80' 260 22 42
    $C.chkHttps = New-WinCheck 'HTTPS' 312 22 64 $false
    $C.lblLogin = New-WinLabel 'Login:' 388 25 42
    $C.txtLogin = New-WinText 'admin' 432 22 95
    $C.lblPass = New-WinLabel 'Password:' 538 25 58
    $C.txtPass = New-WinText '' 598 22 118 $true
    $C.btnConnect = New-WinButton 'Connect' 728 20 108 26
    $C.btnDemo = New-WinButton 'Demo' 846 20 62 26
    $C.btnAbout = New-WinButton 'About' 916 20 80 26
    $C.lblConnStatus = New-WinLabel 'Not connected. Enter the router address and administrator credentials.' 12 55 1020
    $C.lblConnStatus.AutoEllipsis = $true

    [void]$gbConn.Controls.Add($C.lblHost)
    [void]$gbConn.Controls.Add($C.txtHost)
    [void]$gbConn.Controls.Add($C.lblPort)
    [void]$gbConn.Controls.Add($C.txtPort)
    [void]$gbConn.Controls.Add($C.chkHttps)
    [void]$gbConn.Controls.Add($C.lblLogin)
    [void]$gbConn.Controls.Add($C.txtLogin)
    [void]$gbConn.Controls.Add($C.lblPass)
    [void]$gbConn.Controls.Add($C.txtPass)
    [void]$gbConn.Controls.Add($C.btnConnect)
    [void]$gbConn.Controls.Add($C.btnDemo)
    [void]$gbConn.Controls.Add($C.btnAbout)
    [void]$gbConn.Controls.Add($C.lblConnStatus)

    # ================= middle-left: lists =================
    $gbLists = New-Object System.Windows.Forms.GroupBox
    $gbLists.Text = 'Domain name lists (object-group fqdn)'
    $gbLists.Dock = 'Fill'

    $pListBtns = New-Object System.Windows.Forms.FlowLayoutPanel
    $pListBtns.Dock = 'Bottom'
    $pListBtns.Height = 34
    $C.btnSelAll = New-WinButton 'All' 0 4 60 26
    $C.btnSelNone = New-WinButton 'None' 66 4 60 26
    $C.btnRefresh = New-WinButton 'Reload from router' 132 4 130 26
    [void]$pListBtns.Controls.Add($C.btnSelAll)
    [void]$pListBtns.Controls.Add($C.btnSelNone)
    [void]$pListBtns.Controls.Add($C.btnRefresh)

    $C.clbLists = New-Object System.Windows.Forms.CheckedListBox
    $C.clbLists.Dock = 'Fill'
    $C.clbLists.CheckOnClick = $true
    $C.clbLists.HorizontalScrollbar = $true

    [void]$gbLists.Controls.Add($C.clbLists)
    [void]$gbLists.Controls.Add($pListBtns)

    # ================= middle-right top: check settings =================
    # Two-column layout: DNS/network parameters on the left, removal options
    # on the right (this half of the panel is otherwise unused). The group is
    # given a fixed cell height and every control is vertically centered, so
    # the statistics panel below can never cover any of the settings.
    $gbParams = New-Object System.Windows.Forms.GroupBox
    $gbParams.Text = 'Check settings'
    $gbParams.Dock = 'Fill'
    $gbParams.Height = 168

    $tlParams = New-Object System.Windows.Forms.TableLayoutPanel
    $tlParams.Dock = 'Fill'
    $tlParams.ColumnCount = 4
    $tlParams.RowCount = 4
    [void]$tlParams.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 185)))
    [void]$tlParams.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 160)))
    [void]$tlParams.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 12)))
    [void]$tlParams.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    for ($i = 0; $i -lt 4; $i++) {
        [void]$tlParams.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 25)))
    }

    $C.lblDns = New-WinLabel 'DNS servers (comma-separated):' 0 0 181
    $C.lblDns.AutoEllipsis = $true
    $C.txtDns = New-WinText '8.8.8.8, 1.1.1.1' 0 0 155
    $C.lblTimeout = New-WinLabel 'Query timeout, s:' 0 0 181
    $C.numTimeout = New-Object System.Windows.Forms.NumericUpDown
    $C.numTimeout.Minimum = 1; $C.numTimeout.Maximum = 15; $C.numTimeout.Value = 3
    $C.lblAttempts = New-WinLabel 'Attempts per domain:' 0 0 181
    $C.numAttempts = New-Object System.Windows.Forms.NumericUpDown
    $C.numAttempts.Minimum = 1; $C.numAttempts.Maximum = 5; $C.numAttempts.Value = 2
    $C.lblThreads = New-WinLabel 'Parallel threads:' 0 0 181
    $C.numThreads = New-Object System.Windows.Forms.NumericUpDown
    $C.numThreads.Minimum = 5; $C.numThreads.Maximum = 100; $C.numThreads.Value = 30

    $C.chkDnsCheck = New-WinCheck 'Exclude dead domains (DNS check A/AAAA/NS)' 0 0 400 $true
    $C.chkWildcard = New-WinCheck 'Remove entries with "*" (forbidden in KeeneticOS)' 0 0 400 $true
    $C.chkIpCover = New-WinCheck 'Remove IPs covered by a wider subnet' 0 0 400 $true
    $C.chkAggressive = New-WinCheck 'Aggressive dead-domain removal (remove unresolved too)' 0 0 400 $false

    [void]$tlParams.Controls.Add($C.lblDns, 0, 0)
    [void]$tlParams.Controls.Add($C.txtDns, 1, 0)
    [void]$tlParams.Controls.Add($C.lblTimeout, 0, 1)
    [void]$tlParams.Controls.Add($C.numTimeout, 1, 1)
    [void]$tlParams.Controls.Add($C.lblAttempts, 0, 2)
    [void]$tlParams.Controls.Add($C.numAttempts, 1, 2)
    [void]$tlParams.Controls.Add($C.lblThreads, 0, 3)
    [void]$tlParams.Controls.Add($C.numThreads, 1, 3)
    [void]$tlParams.Controls.Add($C.chkDnsCheck, 3, 0)
    [void]$tlParams.Controls.Add($C.chkWildcard, 3, 1)
    [void]$tlParams.Controls.Add($C.chkIpCover, 3, 2)
    [void]$tlParams.Controls.Add($C.chkAggressive, 3, 3)

    # Anchor Left only: keeps the control left-aligned and vertically
    # centered inside its table cell.
    foreach ($ctl in @($C.lblDns, $C.txtDns, $C.lblTimeout, $C.numTimeout, $C.lblAttempts, $C.numAttempts, $C.lblThreads, $C.numThreads, $C.chkDnsCheck, $C.chkWildcard, $C.chkIpCover, $C.chkAggressive)) {
        $ctl.Anchor = 'Left'
        $ctl.Margin = New-Object System.Windows.Forms.Padding(3, 0, 3, 0)
    }
    [void]$gbParams.Controls.Add($tlParams)

    # ================= middle-right bottom: statistics =================
    $gbResults = New-Object System.Windows.Forms.GroupBox
    $gbResults.Text = 'Check statistics (per list)'
    $gbResults.Dock = 'Fill'

    $C.grid = New-Object System.Windows.Forms.DataGridView
    $C.grid.Dock = 'Fill'
    $C.grid.ReadOnly = $true
    $C.grid.RowHeadersVisible = $false
    $C.grid.AllowUserToAddRows = $false
    $C.grid.AllowUserToDeleteRows = $false
    $C.grid.AllowUserToResizeRows = $false
    $C.grid.SelectionMode = 'FullRowSelect'
    $C.grid.AutoSizeColumnsMode = 'Fill'
    foreach ($cn in @('List', 'Original', 'Duplicates', 'Redundant', 'Invalid', 'Dead', 'Unresolved', 'Covered IPs', 'Kept')) {
        [void]$C.grid.Columns.Add($cn, $cn)
    }
    $C.grid.Columns[0].FillWeight = 45
    for ($i = 1; $i -lt 9; $i++) { $C.grid.Columns[$i].FillWeight = 8 }
    [void]$gbResults.Controls.Add($C.grid)

    $tlRight = New-Object System.Windows.Forms.TableLayoutPanel
    $tlRight.Dock = 'Fill'
    $tlRight.ColumnCount = 1
    $tlRight.RowCount = 2
    [void]$tlRight.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    # Fixed height for the settings group: its content is known and static,
    # so an absolute row guarantees all settings stay visible (AutoSize rows
    # mis-measure group boxes and let the statistics panel cover them).
    [void]$tlRight.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 168)))
    [void]$tlRight.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $tlRight.Controls.Add($gbParams, 0, 0)
    $tlRight.Controls.Add($gbResults, 0, 1)

    $tlMid = New-Object System.Windows.Forms.TableLayoutPanel
    $tlMid.Dock = 'Fill'
    $tlMid.ColumnCount = 2
    $tlMid.RowCount = 1
    [void]$tlMid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 360)))
    [void]$tlMid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$tlMid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    $tlMid.Controls.Add($gbLists, 0, 0)
    $tlMid.Controls.Add($tlRight, 1, 0)

    # ================= log group =================
    $gbLog = New-Object System.Windows.Forms.GroupBox
    $gbLog.Text = 'Journal (all operations and errors; a full copy is written to the run log file)'
    $gbLog.Dock = 'Fill'
    $C.txtLog = New-Object System.Windows.Forms.RichTextBox
    $C.txtLog.Dock = 'Fill'
    $C.txtLog.ReadOnly = $true
    $C.txtLog.Font = New-Object System.Drawing.Font('Consolas', 8.25)
    $C.txtLog.BackColor = [System.Drawing.Color]::White
    [void]$gbLog.Controls.Add($C.txtLog)

    # ================= bottom: progress and actions =================
    $pBottom = New-Object System.Windows.Forms.Panel
    $pBottom.Dock = 'Fill'
    $pBottom.Height = 82

    $C.progressMain = New-Object System.Windows.Forms.ProgressBar
    $C.progressMain.Location = New-Object System.Drawing.Point(12, 10)
    $C.progressMain.Size = New-Object System.Drawing.Size(520, 20)
    $C.lblProgress = New-WinLabel 'Ready' 544 14 500
    $C.lblProgress.AutoEllipsis = $true

    $C.btnStart = New-WinButton 'Run check' 12 42 150 30
    $C.btnCancel = New-WinButton 'Cancel' 172 42 80 30
    $C.lblOutDir = New-WinLabel 'Folder:' 272 47 48
    $C.txtOutDir = New-WinText '' 322 43 340
    $C.btnBrowse = New-WinButton 'Browse...' 672 42 80 30
    $C.btnOpen = New-WinButton 'Open folder' 762 42 100 30
    $C.btnOpen.Enabled = $false

    [void]$pBottom.Controls.Add($C.progressMain)
    [void]$pBottom.Controls.Add($C.lblProgress)
    [void]$pBottom.Controls.Add($C.btnStart)
    [void]$pBottom.Controls.Add($C.btnCancel)
    [void]$pBottom.Controls.Add($C.lblOutDir)
    [void]$pBottom.Controls.Add($C.txtOutDir)
    [void]$pBottom.Controls.Add($C.btnBrowse)
    [void]$pBottom.Controls.Add($C.btnOpen)

    # default output folder: Documents\KeeneticDnsCleaner
    $defaultOut = [Environment]::GetFolderPath('MyDocuments')
    if (-not $defaultOut) { $defaultOut = $env:USERPROFILE }
    $C.txtOutDir.Text = (Join-Path $defaultOut 'KeeneticDnsCleaner')

    # ================= root layout =================
    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'
    $root.ColumnCount = 1
    $root.RowCount = 4
    [void]$root.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 190)))
    [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
    $root.Padding = New-Object System.Windows.Forms.Padding(6)
    $root.Controls.Add($gbConn, 0, 0)
    $root.Controls.Add($tlMid, 0, 1)
    $root.Controls.Add($gbLog, 0, 2)
    $root.Controls.Add($pBottom, 0, 3)

    $form = New-Object System.Windows.Forms.Form
    $form.Text = ('{0} {1} - DNS-based routes lists for KeeneticOS 5.1+' -f $Script:AppName, $Script:AppVersion)
    $form.Size = New-Object System.Drawing.Size(1180, 780)
    $form.MinimumSize = New-Object System.Drawing.Size(1080, 680)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    [void]$form.Controls.Add($root)
    $form.AcceptButton = $C.btnConnect

    # ================= About button =================
    # Opens the project home page in the default browser. Falls back to a
    # message box when the URL cannot be launched (locked-down hosts or
    # environments without a registered browser handler).
    $C.btnAbout.Add_Click({
            try {
                Start-Process -FilePath $Script:ProjectUrl
            } catch {
                [void][System.Windows.Forms.MessageBox]::Show(
                    ('Cannot open the project page automatically.' + [Environment]::NewLine +
                    'Please visit: ' + $Script:ProjectUrl),
                    ('Project Home ' + $Script:AppName),
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Information)
            }
        })

    # ================= UI state helper =================
    function Set-UiState {
        param([string]$Mode)
        $busy = ($Mode -eq 'BusyConnect' -or $Mode -eq 'BusyCheck')
        $connected = ($Mode -eq 'Connected')
        $C.btnConnect.Enabled = (-not $busy)
        $C.btnDemo.Enabled = (-not $busy)
        $C.btnRefresh.Enabled = ($connected -and -not $busy)
        $C.btnStart.Enabled = ($connected -and -not $busy)
        $C.btnCancel.Enabled = ($Mode -eq 'BusyCheck')
        foreach ($ctl in @($C.txtHost, $C.txtPort, $C.chkHttps, $C.txtLogin, $C.txtPass, $C.txtDns, $C.numTimeout, $C.numAttempts, $C.numThreads, $C.chkDnsCheck, $C.chkWildcard, $C.chkIpCover, $C.chkAggressive, $C.clbLists, $C.txtOutDir, $C.btnBrowse)) {
            $ctl.Enabled = (-not $busy)
        }
    }

    function Populate-Lists {
        $C.clbLists.BeginUpdate()
        $C.clbLists.Items.Clear()
        foreach ($g in $Sync.Groups) {
            $bind = 'no binding'
            if ($g.Bindings -and @($g.Bindings).Count -gt 0) {
                $bindText = (@($g.Bindings) | Select-Object -First 2) -join '; '
                $bind = 'route: ' + $bindText
            }
            # Show the friendly list name (the description stored on the
            # router, same as in the KeeneticOS web UI); when it differs from
            # the internal object-group name, show the internal name too.
            $disp = Get-ListDisplayName -Group $g
            $label = $disp
            if ($disp -ne [string]$g['Name']) { $label = '{0} ({1})' -f $disp, $g['Name'] }
            [void]$C.clbLists.Items.Add(('{0}  -  {1} entries  [{2}]' -f $label, @($g.Includes).Count, $bind), $true)
        }
        $C.clbLists.EndUpdate()
    }

    # ================= background job helper =================
    function Start-GuiBackground {
        param([string]$ScriptText, $Params)
        $ps = [powershell]::Create()
        [void]$ps.AddScript($ScriptText)
        foreach ($k in $Params.Keys) { [void]$ps.AddParameter($k, $Params[$k]) }
        $h = $ps.BeginInvoke()
        [void]$BgJobs.Add(@{ Ps = $ps; Handle = $h })
    }

    # ================= worker script texts =================
    $connectScript = @'
param($Prelude, $RouterHost, $RciPort, $UseHttps, $RciLogin, $RciPassword, $Sync)
Invoke-Expression $Prelude
Initialize-LogContext -Queue $Sync.LogQueue -Console $false -LogFile ''
try {
    $Sync.StatusText = 'Connecting...'
    $session = Connect-KeeneticRouter -RouterHost $RouterHost -RciPort $RciPort -UseHttps $UseHttps -RciLogin $RciLogin -RciPassword $RciPassword
    $Sync.Session = $session
    $lists = Get-KeeneticLists -Session $session
    $Sync.Groups = $lists
    $Sync.RouterInfo = $session.RouterInfo
    $Sync.Phase = 'ConnectDone'
} catch {
    $Sync.ErrorText = $_.Exception.Message
    $Sync.Phase = 'ConnectFailed'
}
'@

    $refreshScript = @'
param($Prelude, $Session, $Sync)
Invoke-Expression $Prelude
Initialize-LogContext -Queue $Sync.LogQueue -Console $false -LogFile ''
try {
    $lists = Get-KeeneticLists -Session $Session
    $Sync.Groups = $lists
    $Sync.Phase = 'RefreshDone'
} catch {
    $Sync.ErrorText = $_.Exception.Message
    $Sync.Phase = 'Failed'
}
'@

    $orchestratorScript = @'
param($Prelude, $SelectedGroups, $Options, $Sync)
Invoke-Expression $Prelude
Initialize-LogContext -Queue $Sync.LogQueue -Console $false -LogFile ''
try {
    $Sync.Phase = 'Working'
    $Sync.StatusText = 'Normalizing and analyzing lists...'
    # --- Stage A: syntax/dedup/redundancy analysis per list ---
    # Each list is identified by its friendly name (the description stored on
    # the router, shown in the KeeneticOS web UI); the internal object-group
    # name is kept for exact mapping. Output files are named after the
    # friendly name, made unique per run.
    $plans = @()
    $usedFileBases = @{}
    $allDomains = New-Object System.Collections.Generic.List[string]
    $domainSeen = @{}
    foreach ($g in $SelectedGroups) {
        $disp = Get-ListDisplayName -Group $g
        $internal = [string]$g['Name']
        $fileBase = Get-OutputFileBase -DisplayName $disp -InternalName $internal -UsedTable $usedFileBases
        $gridLabel = $disp
        if ($disp -ne $internal) { $gridLabel = '{0} ({1})' -f $disp, $internal }
        Write-Log ('[' + $gridLabel + '] entries: ' + @($g['Includes']).Count + ' - normalization and analysis...') 'INFO'
        $analysis = Invoke-ListAnalysis -Group $g -Options $Options
        $plans += @{ Group = $g; Analysis = $analysis; FileBase = $fileBase; GridLabel = $gridLabel; DisplayName = $disp; InternalName = $internal }
        if ($Options.RemoveDead) {
            foreach ($rec in $analysis.Records) {
                if ($rec.Status -eq 'Kept' -and $rec.Kind -eq 'Domain') {
                    $d = [string]$rec.Value
                    if (-not $domainSeen.ContainsKey($d)) { $domainSeen[$d] = $true; [void]$allDomains.Add($d) }
                }
            }
        }
        $st = $analysis.Stats
        Write-Log ('[' + $gridLabel + '] after analysis: duplicates {0}, redundant {1}, invalid {2}, covered IPs {3}.' -f $st.Duplicates, $st.Redundant, ($st.Invalid + $st.Wildcard), $st.CoveredIp) 'INFO'
    }
    # --- Stage B: DNS resolvability, parallel workers (TZ 2.2.4, 2.4.2) ---
    $dnsResults = @{}
    if ($Options.RemoveDead -and $allDomains.Count -gt 0) {
        $Sync.ProgressMax = $allDomains.Count
        $Sync.ProgressCur = 0
        $Sync.StatusText = ('DNS check: 0 of ' + $allDomains.Count + ' domains...')
        Write-Log ('DNS resolvability check: {0} unique domains, servers: {1}, timeout {2} ms, attempts {3}.' -f $allDomains.Count, ($Options.Servers -join ', '), $Options.TimeoutMs, $Options.Attempts) 'INFO'
        $dnsResults = Invoke-DnsCheckParallel -Items $allDomains.ToArray() -Servers $Options.Servers -TimeoutMs $Options.TimeoutMs -Attempts $Options.Attempts -Threads $Options.Threads -Sync $Sync -Prelude $Prelude
        $deadCount = 0
        $unresolvedCount = 0
        foreach ($d in $dnsResults.Keys) {
            $vd = 'Indeterminate'
            if ($dnsResults[$d].ContainsKey('Verdict')) { $vd = [string]$dnsResults[$d]['Verdict'] }
            elseif ($dnsResults[$d].Alive) { $vd = 'Alive' }
            if ($vd -eq 'Dead') { $deadCount++ } elseif ($vd -eq 'Indeterminate') { $unresolvedCount++ }
        }
        Write-Log ('DNS check finished: dead {0}, unresolved (kept by default) {1}, of {2} domains.' -f $deadCount, $unresolvedCount, $allDomains.Count) 'OK'
    } else {
        Write-Log 'DNS check is disabled by option - dead domains will not be detected.' 'WARN'
    }
    # --- Stage C: finalize, save cleaned lists, deleted entries and the report ---
    $allRows = New-Object System.Collections.Generic.List[object]
    foreach ($p in $plans) {
        $final = Complete-ListCheck -Group $p.Group -Analysis $p.Analysis -DnsResults $dnsResults -Options $Options
        $keptArr = [string[]]$final.Kept.ToArray()
        $path = Save-CleanedList -FileBase $p.FileBase -Entries $keptArr -OutDir $Options.OutDirRun
        $delPath = Save-DeletedEntries -FileBase $p.FileBase -DisplayName $p.DisplayName -InternalName $p.InternalName -Rows $final.Rows -OutDir $Options.OutDirRun
        foreach ($r in $final.Rows) { [void]$allRows.Add($r) }
        $st = $final.Stats
        $row = [ordered]@{
            'List'        = $p.GridLabel
            'Original'    = $st.Raw
            'Duplicates'  = $st.Duplicates
            'Redundant'   = $st.Redundant
            'Invalid'     = ($st.Invalid + $st.Wildcard)
            'Dead'        = $st.Dead
            'Unresolved'  = $st.Unresolved
            'Covered IPs' = $st.CoveredIp
            'Kept'        = $final.Kept.Count
        }
        [void]$Sync.ResultRows.Add($row)
        $Sync.ResultRowsDirty = $true
        Write-Log ('[' + $p.GridLabel + '] kept entries: {0} -> {1}' -f $final.Kept.Count, $path) 'OK'
        if ($delPath) {
            Write-Log ('[' + $p.GridLabel + '] removed entries (for manual analysis): {0} -> {1}' -f ($final.Rows | Where-Object { [string]$_['Status'] -eq 'Removed' }).Count, $delPath) 'OK'
        } else {
            Write-Log ('[' + $p.GridLabel + '] nothing was removed - no _deleted file written.') 'INFO'
        }
        Write-Log ('[' + $p.GridLabel + '] totals: original {0}, removed {1} (duplicates {2}, redundant {3}, invalid {4}, dead {5}, covered IPs {6}), unresolved kept {7}, final kept {8}.' -f $st.Raw, ($st.Duplicates + $st.Redundant + $st.Invalid + $st.Wildcard + $st.Dead + $st.CoveredIp), $st.Duplicates, $st.Redundant, ($st.Invalid + $st.Wildcard), $st.Dead, $st.CoveredIp, $st.Unresolved, $final.Kept.Count) 'INFO'
    }
    $csvPath = Save-ReportCsv -Rows $allRows -OutDir $Options.OutDirRun
    Write-Log ('Detailed CSV report saved: ' + $csvPath) 'OK'
    if ($Sync.Cancel) {
        $Sync.StatusText = 'Check was cancelled by user; partial results have been saved.'
    }
    $Sync.ProgressCur = [int]$Sync.ProgressMax
    $Sync.Phase = 'Done'
} catch {
    $Sync.ErrorText = $_.Exception.Message
    $Sync.Phase = 'Failed'
}
'@

    # ---- preludes for worker runspaces ----
    $checkPrelude = Build-Prelude -Names @(
        'Initialize-LogContext', 'Write-Log',
        'Get-EntryKind', 'Test-FqdnSyntax', 'ConvertTo-NormalizedEntry',
        'Test-IsPublicSuffix', 'Find-RedundantDomains',
        'ConvertTo-IPv4UInt', 'Get-IPv4NetworkInfo', 'Test-IPv4Covered',
        'Get-IPv6AddrBytes', 'Test-IPv6Covered', 'Remove-CoveredIpEntries',
        'Invoke-ListAnalysis', 'Complete-ListCheck',
        'New-DnsQueryPacket', 'Skip-DnsName', 'Read-DnsName', 'Read-DnsResponse',
        'Read-StreamExact', 'New-DnsUdpClient', 'Invoke-DnsQueryUdp',
        'Invoke-DnsQueryTcp', 'Invoke-DnsQuery', 'Test-DomainResolvable', 'Invoke-DnsCheckParallel',
        'Get-ListDisplayName', 'Get-OutputFileBase', 'Sanitize-FileName',
        'Save-CleanedList', 'Save-DeletedEntries', 'ConvertTo-CsvField', 'Save-ReportCsv'
    )
    $connectPrelude = Build-Prelude -Names @(
        'Initialize-LogContext', 'Write-Log',
        'Get-EndpointHostPort', 'Enable-RouterTlsBypass',
        'Get-EntryKind', 'Test-FqdnSyntax', 'ConvertTo-NormalizedEntry',
        'Read-HttpResponseText', 'Invoke-HttpJson', 'ConvertTo-ConnectionErrorText',
        'Invoke-RciCommand', 'Get-RouterInfoText',
        'Get-OrAddGroup', 'Parse-ConfigGroups', 'ConvertTo-ConfigLines',
        'ConvertTo-EntryStringList', 'Add-StructuredGroup', 'Find-GroupsInJson',
        'Get-ListDisplayName', 'Get-KeeneticLists', 'Connect-KeeneticRouter'
    )

    # ================= event handlers =================
    $C.btnConnect.Add_Click({
            $hostName = $C.txtHost.Text.Trim()
            $login = $C.txtLogin.Text.Trim()
            $pass = $C.txtPass.Text
            $port = 80
            if (-not [int]::TryParse($C.txtPort.Text.Trim(), [ref]$port)) { $port = 80 }
            if ($hostName.Length -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Enter the router IP address or host name.', 'Input check', 'OK', 'Warning')
                return
            }
            if ($login.Length -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Enter the administrator login.', 'Input check', 'OK', 'Warning')
                return
            }
            Set-UiState 'BusyConnect'
            $Sync.ErrorText = ''
            $Sync.StatusText = ('Connecting to ' + $hostName + '...')
            Write-Log ('Connecting to router ' + $hostName + ':' + $port + ' as "' + $login + '"...') 'INFO'
            Start-GuiBackground -ScriptText $connectScript -Params @{
                Prelude = $connectPrelude; RouterHost = $hostName; RciPort = $port
                UseHttps = [bool]$C.chkHttps.Checked; RciLogin = $login
                RciPassword = $pass; Sync = $Sync
            }
            # Password is kept in memory only; the textbox is cleared on success
            # inside the timer phase handler (TZ 4.4).
        })

    $C.btnRefresh.Add_Click({
            if ($null -eq $Sync.Session) { return }
            Set-UiState 'BusyConnect'
            $Sync.StatusText = 'Reloading lists from router...'
            Start-GuiBackground -ScriptText $refreshScript -Params @{
                Prelude = $connectPrelude; Session = $Sync.Session; Sync = $Sync
            }
        })

    $C.btnDemo.Add_Click({
            $Sync.Session = $null
            $Sync.Groups = New-DemoGroups
            $Sync.RouterInfo = 'DEMO MODE (no router)'
            $C.lblConnStatus.Text = 'Demo mode: built-in test lists are loaded (acceptance criteria 6.1-6.5). DNS checks run against real DNS servers.'
            Populate-Lists
            Set-UiState 'Connected'
            $Sync.StatusText = 'Demo mode: 4 test lists loaded. Press "Run check".'
            Write-Log 'Demo mode: loaded 4 built-in test lists (Basic Test, Multi-Level Zones, Wildcards And Junk, IP Lists); friendly names are shown as on the router.' 'INFO'
        })

    $C.btnSelAll.Add_Click({
            for ($i = 0; $i -lt $C.clbLists.Items.Count; $i++) { $C.clbLists.SetItemChecked($i, $true) }
        })
    $C.btnSelNone.Add_Click({
            for ($i = 0; $i -lt $C.clbLists.Items.Count; $i++) { $C.clbLists.SetItemChecked($i, $false) }
        })

    $C.btnStart.Add_Click({
            $checkedIdx = @($C.clbLists.CheckedIndices)
            if ($checkedIdx.Count -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Check at least one list in the list box.', 'Input check', 'OK', 'Warning')
                return
            }
            $selected = @()
            foreach ($i in $checkedIdx) {
                if ($i -ge 0 -and $i -lt $Sync.Groups.Count) { $selected += $Sync.Groups[$i] }
            }
            if ($selected.Count -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show($form, 'Internal error: selected lists do not match loaded groups. Reload the lists.', 'Error', 'OK', 'Error')
                return
            }
            # Parse DNS servers (TZ 2.2.4: public or user-specified).
            $servers = @()
            foreach ($s in ($C.txtDns.Text -split '[,;\s]+')) {
                $s = $s.Trim()
                if ($s.Length -eq 0) { continue }
                $ip = $null
                if ([System.Net.IPAddress]::TryParse($s, [ref]$ip)) { $servers += $s }
                else { Write-Log ('DNS server "' + $s + '" is not a valid IP address - skipped.') 'WARN' }
            }
            if ($servers.Count -eq 0) {
                $servers = $Script:DefaultDnsServers
                Write-Log ('No valid DNS servers entered - using defaults: ' + ($servers -join ', ')) 'WARN'
            }
            # Output folder for this run.
            $rootDir = $C.txtOutDir.Text.Trim()
            if ($rootDir.Length -eq 0) {
                $rootDir = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'KeeneticDnsCleaner')
            }
            try {
                [void][System.IO.Directory]::CreateDirectory($rootDir)
                $runDir = Join-Path $rootDir (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss')
                [void][System.IO.Directory]::CreateDirectory($runDir)
            } catch {
                [void][System.Windows.Forms.MessageBox]::Show($form, ('Cannot create the results folder: ' + $_.Exception.Message), 'Error', 'OK', 'Error')
                return
            }
            $options = @{
                Servers = [string[]]$servers
                TimeoutMs = ([int]$C.numTimeout.Value * 1000)
                Attempts = [int]$C.numAttempts.Value
                Threads = [int]$C.numThreads.Value
                RemoveDead = [bool]$C.chkDnsCheck.Checked
                RemoveWildcard = [bool]$C.chkWildcard.Checked
                IpContainment = [bool]$C.chkIpCover.Checked
                AggressiveDeadRemoval = [bool]$C.chkAggressive.Checked
                OutDirRun = $runDir
            }
            $Sync.OutDirRun = $runDir
            $Sync.LogFile = (Join-Path $runDir 'check_run.log')
            $Sync.Cancel = $false
            $Sync.ProgressCur = 0
            $Sync.ProgressMax = 0
            $Sync.ErrorText = ''
            $Sync.ResultRows.Clear()
            $Sync.ResultRowsDirty = $true
            $C.grid.Rows.Clear()
            $C.btnOpen.Enabled = $false
            Set-UiState 'BusyCheck'
            $Sync.StatusText = 'Check started...'
            Write-Log ('=== Check started: lists {0}, DNS servers {1}, timeout {2} ms, attempts {3}, threads {4}, out folder {5} ===' -f $selected.Count, ($servers -join ', '), $options.TimeoutMs, $options.Attempts, $options.Threads, $runDir) 'INFO'
            Start-GuiBackground -ScriptText $orchestratorScript -Params @{
                Prelude = $checkPrelude; SelectedGroups = $selected; Options = $options; Sync = $Sync
            }
        })

    $C.btnCancel.Add_Click({
            $Sync.Cancel = $true
            $Sync.StatusText = 'Cancelling...'
            Write-Log 'Cancellation requested by user.' 'WARN'
        })

    $C.btnBrowse.Add_Click({
            $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
            $dlg.Description = 'Folder for cleaned lists and reports'
            if (Test-Path $C.txtOutDir.Text) { $dlg.SelectedPath = $C.txtOutDir.Text }
            if ($dlg.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
                $C.txtOutDir.Text = $dlg.SelectedPath
            }
        })

    $C.btnOpen.Add_Click({
            $d = [string]$Sync.OutDirRun
            if (-not $d -or -not (Test-Path $d)) { $d = $C.txtOutDir.Text }
            if ($d -and (Test-Path $d)) {
                Start-Process explorer.exe -ArgumentList ('"' + $d + '"')
            }
        })

    # ================= UI timer: polls background state =================
    $C.timer = New-Object System.Windows.Forms.Timer
    $C.timer.Interval = 120
    $C.timer.Add_Tick({
            try {
                # 1) dispose completed background jobs
                for ($i = $BgJobs.Count - 1; $i -ge 0; $i--) {
                    $j = $BgJobs[$i]
                    if ($j.Handle.IsCompleted) {
                        try { [void]$j.Ps.EndInvoke($j.Handle) } catch { }
                        if ($j.Ps.HadErrors) {
                            foreach ($e in $j.Ps.Streams.Error) {
                                Write-Log ('Background error: ' + $e.Exception.Message) 'ERROR'
                            }
                        }
                        try { $j.Ps.Dispose() } catch { }
                        $BgJobs.RemoveAt($i)
                    }
                }
                # 2) drain the log queue into the journal and the log file (TZ 4.3)
                $lines = New-Object System.Collections.Generic.List[string]
                $line = $null
                while ($Sync.LogQueue.TryDequeue([ref]$line)) { [void]$lines.Add($line) }
                if ($lines.Count -gt 0) {
                    $text = ($lines -join "`r`n")
                    $C.txtLog.AppendText($text + "`r`n")
                    if ($C.txtLog.TextLength -gt 400000) {
                        $C.txtLog.Clear()
                        $C.txtLog.AppendText("--- journal truncated (overflow) ---`r`n")
                    }
                    $C.txtLog.SelectionStart = $C.txtLog.TextLength
                    $C.txtLog.ScrollToCaret()
                    if ($Sync.LogFile) {
                        try {
                            [System.IO.File]::AppendAllText([string]$Sync.LogFile, $text + "`r`n", [System.Text.UTF8Encoding]::new($true))
                        } catch { }
                    }
                }
                # 3) progress bar and status line (TZ 2.4.2, 6.5)
                if ([int]$Sync.ProgressMax -gt 0) {
                    $C.progressMain.Maximum = [int]$Sync.ProgressMax
                    $v = [int]$Sync.ProgressCur
                    if ($v -lt $C.progressMain.Minimum) { $v = $C.progressMain.Minimum }
                    if ($v -gt [int]$Sync.ProgressMax) { $v = [int]$Sync.ProgressMax }
                    $C.progressMain.Value = $v
                }
                $C.lblProgress.Text = [string]$Sync.StatusText
                # 4) refresh statistics grid when new rows arrived
                if ($Sync.ResultRowsDirty) {
                    $Sync.ResultRowsDirty = $false
                    $C.grid.Rows.Clear()
                    foreach ($r in $Sync.ResultRows) {
                        [void]$C.grid.Rows.Add([object[]]@(
                                [string]$r['List'], [string]$r['Original'], [string]$r['Duplicates'], [string]$r['Redundant'],
                                [string]$r['Invalid'], [string]$r['Dead'], [string]$r['Unresolved'], [string]$r['Covered IPs'], [string]$r['Kept']
                            ))
                    }
                }
                # 5) phase transitions
                $phase = [string]$Sync.Phase
                if ($phase -eq 'ConnectDone') {
                    $Sync.Phase = 'Idle'
                    $Sync.StatusText = ('Connected: ' + [string]$Sync.RouterInfo)
                    $C.lblConnStatus.Text = ('Connected: {0}. Lists found: {1} (all checked; uncheck the ones you do not need).' -f $Sync.RouterInfo, $Sync.Groups.Count)
                    Populate-Lists
                    $C.txtPass.Clear()   # password no longer needed: the session cookie is used (TZ 4.4)
                    Set-UiState 'Connected'
                } elseif ($phase -eq 'RefreshDone') {
                    $Sync.Phase = 'Idle'
                    $Sync.StatusText = 'Lists reloaded from router.'
                    Populate-Lists
                    Set-UiState 'Connected'
                } elseif ($phase -eq 'ConnectFailed') {
                    $Sync.Phase = 'Idle'
                    Set-UiState 'Startup'
                    $msg = [string]$Sync.ErrorText
                    $C.lblConnStatus.Text = 'Not connected.'
                    $Sync.StatusText = 'Connection failed.'
                    Write-Log $msg 'ERROR'
                    [void][System.Windows.Forms.MessageBox]::Show($form, $msg, 'Connection error', 'OK', 'Error')
                } elseif ($phase -eq 'Failed') {
                    $Sync.Phase = 'Idle'
                    if ($Sync.Groups.Count -gt 0) { Set-UiState 'Connected' } else { Set-UiState 'Startup' }
                    $msg = [string]$Sync.ErrorText
                    $Sync.StatusText = ('Error: ' + $msg)
                    Write-Log $msg 'ERROR'
                    [void][System.Windows.Forms.MessageBox]::Show($form, $msg, 'Check error', 'OK', 'Error')
                } elseif ($phase -eq 'Done') {
                    $Sync.Phase = 'Idle'
                    if ($Sync.Groups.Count -gt 0) { Set-UiState 'Connected' } else { Set-UiState 'Startup' }
                    $C.btnOpen.Enabled = $true
                    $Sync.StatusText = ('Done. Results are saved in: ' + [string]$Sync.OutDirRun)
                    Write-Log ('=== Check finished. Files saved to: ' + [string]$Sync.OutDirRun + ' ===') 'OK'
                }
            } catch {
                # Never let the timer crash the UI loop.
                try { $Sync.Phase = 'Idle' } catch { }
            }
        })
    $C.timer.Start()

    $form.Add_FormClosing({
            $Sync.Cancel = $true
            $C.timer.Stop()
            foreach ($j in $BgJobs) { try { $j.Ps.Stop() } catch { } }
            $C.txtPass.Clear()   # clear the password from memory (TZ 4.4)
        })

    Set-UiState 'Startup'
    Write-Log ('{0} {1} started. PowerShell {2}.' -f $Script:AppName, $Script:AppVersion, $PSVersionTable.PSVersion.ToString()) 'INFO'
    Write-Log 'Step 1: connect to the router (Connect) or load demo lists (Demo).' 'INFO'
    Write-Log 'Step 2: select lists, adjust check settings and press "Run check".' 'INFO'
    Write-Log 'Step 3: upload the *_cleaned.txt files back into KeeneticOS manually (Web UI); *_deleted.txt files are for manual analysis only.' 'INFO'
    [void]$form.ShowDialog()
    $form.Dispose()
}

# =====================================================================
# Entry point
# =====================================================================

if ($SelfTest) {
    $fails = Invoke-SelfTest
    if ($fails -gt 0) { exit 1 }
    exit 0
}

Show-MainWindow
