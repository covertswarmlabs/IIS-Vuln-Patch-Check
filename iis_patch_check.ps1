<#
.SYNOPSIS
    CovertSwarm IIS Patch Check. Read-only host check for three Microsoft IIS vulnerabilities from December 2026:
    CVE-2026-105519 (IIS path-equivalence access bypass), CVE-2026-142748 (NemesIIS) and
    CVE-2026-145705 (IIS2Bleed).

.DESCRIPTION
    Run locally on a Windows server, ideally from an elevated 64-bit PowerShell session.
    The script only reads the registry, file versions, the installed-update list, running
    IIS worker processes and IIS configuration (through Microsoft.Web.Administration, opened
    read-only where supported). It never changes configuration, installs updates, restarts
    services or contacts other machines.

    CVE-2026-105519  IIS path-equivalence flaw that lets an unauthenticated request get past
                     configuration-based access restrictions in ASP.NET applications that use
                     Forms authentication. Fixed by the out-of-band Windows update of
                     10 December 2026. Checked by comparing the running OS build
                     (CurrentBuild.UBR) with Microsoft's fixed build.
    CVE-2026-142748  NemesIIS: pre-authentication remote code execution in ASP.NET on .NET
                     Framework. Fixed by the .NET Framework update of 8 December 2026.
                     Checked by comparing every System.Web.dll on disk, and the copies loaded
                     by running IIS worker processes (w3wp.exe), with the fixed file versions.
    CVE-2026-145705  IIS2Bleed: out-of-bounds read in HTTP.sys (HTTP/2 and HTTP/3). Fixed by
                     the Windows update of 8 December 2026. Checked by comparing the running
                     OS build with Microsoft's fixed build.

    The .NET Framework and Windows updates are separate: a server needs both.
    Windows cumulative updates are cumulative, so later updates are recognised as fixed.

    For exposure context it records only true/false conditions and counts (Forms
    authentication, access rules in web.config, explicit machineKey, HTTP/2 and HTTP/3
    settings). It never exports web.config contents, machine keys, connection strings, app
    pool identities or other secrets.

    Verdicts per CVE: PATCHED_VERIFIED, VULNERABLE_UNPATCHED, PATCHED_PENDING_RESTART,
                      NOT_APPLICABLE_VERIFIED, NO_VENDOR_FIX_AVAILABLE, UNKNOWN

    Exit code (worst result across the three CVEs): 0 = all patched or not applicable,
    1 = at least one vulnerable or without a vendor fix, 2 = patched but restart pending,
    3 = unknown (insufficient evidence).

.PARAMETER OutputFile
    Write the full JSON result to this file (UTF-8).

.PARAMETER Customer
    Customer name recorded in the output (used by iis_report.py to keep customers separate).

.PARAMETER AssetUrl
    One or more public URLs served by this server, recorded so the report can match host
    evidence to externally scanned assets.

.PARAMETER InventoryFile
    Evaluate a previously collected inventory or a synthetic test fixture instead of this
    machine. Accepts either a full output file from this script or a bare inventory object.

.PARAMETER Json
    Write the JSON result to standard output.

.PARAMETER Quiet
    Suppress the terminal summary.

.EXAMPLE
    .\iis_patch_check.ps1 -OutputFile server-assessment.json

.EXAMPLE
    .\iis_patch_check.ps1 -OutputFile web01.json -Customer "Contoso Ltd" -AssetUrl https://www.contoso.example/

.NOTES
    CovertSwarm IIS Patch Check, version 2.1.0.
    Provided by CovertSwarm (https://www.covertswarm.com) for authorised client assessments.
    Windows PowerShell 4.0+ or PowerShell 7. Run elevated for complete results.

.LINK
    https://www.covertswarm.com
#>
[CmdletBinding()]
param(
    [string]$OutputFile,
    [string]$Customer,
    [string[]]$AssetUrl = @(),
    [string]$InventoryFile,
    [switch]$Json,
    [switch]$Quiet
)

$ToolName = 'CovertSwarm IIS Patch Check'
$ToolVendor = 'CovertSwarm'
$ToolVersion = '2.1.0'
$FixDataSource = 'Microsoft Security Update Guide (api.msrc.microsoft.com/sug/v2.0 affectedProduct): CVE-2026-105519 (out-of-band release 2026-12-10, retrieved 2026-12-11); CVE-2026-142748 and CVE-2026-145705 (release 2026-12-08, retrieved 2026-12-09)'

# ------------------------------------------------------------------------------------------
# Vendor fix data (MSRC).
# CVE-2026-105519 and IIS2Bleed: fixed OS build is CurrentBuild.UBR. Server = $true/$false where
# client and server editions share a build number with different fixed revisions.
# ------------------------------------------------------------------------------------------
$Cve105519Fix = @(
    @{ Build = 14393; Server = $null;  Ubr = 9784;  KB = 'KB5143581'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows Server 2016 / Windows 10 1607' }
    @{ Build = 17763; Server = $null;  Ubr = 9625;  KB = 'KB5143582'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows Server 2019 / Windows 10 1809' }
    @{ Build = 19044; Server = $null;  Ubr = 7943;  KB = 'KB5143583'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 10 21H2' }
    @{ Build = 19045; Server = $null;  Ubr = 7943;  KB = 'KB5143583'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 10 22H2' }
    @{ Build = 20348; Server = $null;  Ubr = 6019;  KB = 'KB5143584'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows Server 2022' }
    @{ Build = 26100; Server = $true;  Ubr = 34034; KB = 'KB5143580'; HotpatchUbr = 33922; HotpatchKB = 'KB5143588'; Label = 'Windows Server 2025' }
    @{ Build = 26100; Server = $false; Ubr = 10251; KB = 'KB5143579'; HotpatchUbr = 10187; HotpatchKB = 'KB5143587'; Label = 'Windows 11 24H2' }
    @{ Build = 26200; Server = $false; Ubr = 10251; KB = 'KB5143579'; HotpatchUbr = 10187; HotpatchKB = 'KB5143587'; Label = 'Windows 11 25H2' }
    @{ Build = 26300; Server = $false; Ubr = 10251; KB = 'KB5143579'; HotpatchUbr = 10187; HotpatchKB = 'KB5143587'; Label = 'Windows 11 26H2' }
    @{ Build = 28000; Server = $null;  Ubr = 3782;  KB = 'KB5143578'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 11 26H1' }
)

$IIS2BleedFix = @(
    @{ Build = 17763; Server = $null;  Ubr = 9623;  KB = 'KB5134640'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows Server 2019 / Windows 10 1809' }
    @{ Build = 19044; Server = $null;  Ubr = 7940;  KB = 'KB5134642'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 10 21H2' }
    @{ Build = 19045; Server = $null;  Ubr = 7940;  KB = 'KB5134642'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 10 22H2' }
    @{ Build = 20348; Server = $null;  Ubr = 6016;  KB = 'KB5133464'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows Server 2022' }
    @{ Build = 26100; Server = $true;  Ubr = 34029; KB = 'KB5134635'; HotpatchUbr = 33917; HotpatchKB = 'KB5134633'; Label = 'Windows Server 2025' }
    @{ Build = 26100; Server = $false; Ubr = 10248; KB = 'KB5135566'; HotpatchUbr = 10185; HotpatchKB = 'KB5135659'; Label = 'Windows 11 24H2' }
    @{ Build = 26200; Server = $false; Ubr = 10248; KB = 'KB5135566'; HotpatchUbr = 10185; HotpatchKB = 'KB5135659'; Label = 'Windows 11 25H2' }
    @{ Build = 26300; Server = $false; Ubr = 10248; KB = 'KB5135566'; HotpatchUbr = 10185; HotpatchKB = 'KB5135659'; Label = 'Windows 11 26H2' }
    @{ Build = 28000; Server = $null;  Ubr = 3779;  KB = 'KB5135564'; HotpatchUbr = $null; HotpatchKB = $null; Label = 'Windows 11 26H1' }
)
$HttpSysHttp2MinBuild = 10240   # HTTP.sys implements HTTP/2 from Windows 10 / Server 2016 onwards

# NemesIIS: fixed System.Web.dll file version per .NET Framework servicing branch. Keys are Windows builds.
#   CLR2 = .NET 3.5 (2.0.50727.x), NET47 = 4.6.2-4.7.2 (4.7.x), NET48 = 4.8 (4.8.<9000),
#   NET481 = 4.8.1 (4.8.9000+; the 26H2 line uses 4.8.10000+)
$NemesIISFix = @{
    14393 = @{ CLR2 = @{ Fixed = '2.0.50727.8990'; KBs = @('KB5134786') }
               NET47 = @{ Fixed = '4.7.4152.0'; KBs = @('KB5134786') }
               NET48 = @{ Fixed = '4.8.4813.0'; KBs = @('KB5137295') } }
    17763 = @{ CLR2 = @{ Fixed = '2.0.50727.9077'; KBs = @('KB5137289', 'KB5137290') }
               NET47 = @{ Fixed = '4.7.4152.0'; KBs = @('KB5137290') }
               NET48 = @{ Fixed = '4.8.4813.0'; KBs = @('KB5137289') } }
    19044 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137285', 'KB5137288') }
               NET48 = @{ Fixed = '4.8.4813.0'; KBs = @('KB5137288') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137285') } }
    19045 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137285', 'KB5137288') }
               NET48 = @{ Fixed = '4.8.4813.0'; KBs = @('KB5137288') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137285') } }
    20348 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137284', 'KB5137287') }
               NET48 = @{ Fixed = '4.8.4813.0'; KBs = @('KB5137287') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137284') } }
    22631 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137286') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137286') } }
    26100 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137282') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137282') } }
    26200 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137282') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137282') } }
    26300 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5137299') }
               NET481 = @{ Fixed = '4.8.10011.0'; KBs = @('KB5137299') } }
    28000 = @{ CLR2 = @{ Fixed = '2.0.50727.9192'; KBs = @('KB5138063') }
               NET481 = @{ Fixed = '4.8.9366.0'; KBs = @('KB5137297') } }
}
# Affected per CERT-EU 2026-024 and Searchlight Cyber, but MSRC lists no update.
$NemesIISNoFixBuilds = @(9200, 9600)

# ------------------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------------------
function Get-RegValue([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Get-FileVersionString($Item) {
    $vi = $Item.VersionInfo
    "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
}

function ConvertTo-VersionOrNull($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    try { return [version]"$Value" } catch { return $null }
}

function ConvertTo-UtcDate($Value) {
    # PowerShell 7 ConvertFrom-Json turns ISO strings into DateTime; Windows PowerShell keeps strings.
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return $Value.ToUniversalTime()
    }
    try {
        return [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture,
            ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal))
    } catch { return $null }
}

function Get-NonNull($Value) {
    # @($null) has Count 1 in PowerShell; this returns only real items.
    @($Value | Where-Object { $null -ne $_ -and "$_" -ne '' })
}

function Get-SystemWebBranch([version]$V) {
    if ($V.Major -eq 2 -and $V.Minor -eq 0) { return 'CLR2' }
    if ($V.Major -eq 4 -and ($V.Minor -eq 6 -or $V.Minor -eq 7)) { return 'NET47' }
    if ($V.Major -eq 4 -and $V.Minor -eq 8) { if ($V.Build -lt 9000) { return 'NET48' } else { return 'NET481' } }
    return $null
}

function Get-DotNetName($Release) {
    if ($null -eq $Release) { return $null }
    $r = [int]$Release
    if ($r -ge 533320) { return '4.8.1' }
    if ($r -ge 528040) { return '4.8' }
    if ($r -ge 461808) { return '4.7.2' }
    if ($r -ge 461308) { return '4.7.1' }
    if ($r -ge 460798) { return '4.7' }
    if ($r -ge 394802) { return '4.6.2' }
    return "older than 4.6.2 (release $r)"
}

function New-Verdict([string]$Cve, [string]$Name) {
    [ordered]@{
        cve          = $Cve
        name         = $Name
        verdict      = 'UNKNOWN'
        confidence   = 'LOW'
        reasons      = New-Object System.Collections.Generic.List[string]
        expected_kbs = New-Object System.Collections.Generic.List[string]
        evidence     = [ordered]@{}
        exposure     = [ordered]@{}
        limitations  = New-Object System.Collections.Generic.List[string]
    }
}

function Set-Verdict($V, [string]$Verdict, [string]$Confidence, [string]$Reason) {
    $V.verdict = $Verdict
    $V.confidence = $Confidence
    if ($Reason) { $V.reasons.Add($Reason) }
}

function Get-HotfixIds($Inv) {
    $ids = @{}
    foreach ($h in @($Inv.hotfixes)) { if ($h -and $h.id) { $ids["$($h.id)".ToUpperInvariant()] = $h.installed_on } }
    $ids
}

function Test-IsServer($Inv) {
    $pt = $Inv.os.product_type
    if ($null -ne $pt -and "$pt" -ne '') { return ([int]$pt -eq 2 -or [int]$pt -eq 3) }
    $it = "$($Inv.os.installation_type)"
    if ($it) { return ($it -like 'Server*') }
    return $null
}

function Select-FixRow($Table, $Inv, [int]$Build, $V) {
    # Returns the fix row for this build and edition, or $null (and sets UNKNOWN when the edition is ambiguous).
    $rows = @($Table | Where-Object { $_.Build -eq $Build })
    if ($rows.Count -eq 1 -and $null -eq $rows[0].Server) { return $rows[0] }
    if ($rows.Count -eq 0) { return $null }
    $isServer = Test-IsServer $Inv
    if ($null -eq $isServer) {
        Set-Verdict $V 'UNKNOWN' 'LOW' "Build $Build is shared by client and server editions with different fixed builds, and the edition could not be determined"
        return $null
    }
    return (@($rows | Where-Object { $_.Server -eq $isServer -or $null -eq $_.Server }) | Select-Object -First 1)
}

# ------------------------------------------------------------------------------------------
# Collection (live mode only). Read-only.
# ------------------------------------------------------------------------------------------
function Get-AppConditions($Sm, [string]$SiteName, $App) {
    # Booleans only. The web.config text is inspected in memory and never leaves this function.
    $cond = [ordered]@{ forms_auth = $null; webconfig_present = $null; webconfig_deny_rules = $null
        webconfig_location_rules = $null; url_authorization_deny_rules = $null; explicit_machine_key = $null }
    try {
        $cfg = $Sm.GetWebConfiguration($SiteName, $App.Path)
        try {
            $mode = "$($cfg.GetSection('system.web/authentication').GetAttributeValue('mode'))"
            $cond.forms_auth = ($mode -eq 'Forms' -or $mode -eq '3')
        } catch { }
        try {
            $mk = $cfg.GetSection('system.web/machineKey')
            $vk = "$($mk.GetAttributeValue('validationKey'))"
            $cond.explicit_machine_key = ([bool]$mk.IsLocallyStored -and -not ($vk -like 'AutoGenerate*'))
            Remove-Variable vk -ErrorAction SilentlyContinue
        } catch { }
    } catch { }
    try {
        $phys = [Environment]::ExpandEnvironmentVariables("$($App.VirtualDirectories['/'].PhysicalPath)")
        $wc = Join-Path $phys 'web.config'
        $cond.webconfig_present = Test-Path -LiteralPath $wc
        if ($cond.webconfig_present) {
            $text = [System.IO.File]::ReadAllText($wc)
            $cond.webconfig_deny_rules = [bool]($text -match '<deny\b')
            $cond.webconfig_location_rules = [bool]($text -match '<location\b[^>]*\bpath\s*=')
            $cond.url_authorization_deny_rules = [bool]($text -match '<add\b[^>]*\baccessType\s*=\s*["'']Deny')
            if ($null -eq $cond.forms_auth -and $text -match '<authentication\b[^>]*\bmode\s*=\s*["'']Forms') { $cond.forms_auth = $true }
            Remove-Variable text -ErrorAction SilentlyContinue
        }
    } catch { }
    $cond
}

function Get-SiteRouteConditions($Sm, $Site, $Fso) {
    # IIS2Bleed web.config route conditions for the site root: booleans only, values never leave this function.
    $cond = [ordered]@{ webconfig_present = $null; webconfig_has_short_name = $null; run_all_managed_modules = $null
        explicit_machine_key_in_site = $null; deny_tilde_sequence = $null }
    try {
        $root = $Site.Applications['/']
        $phys = [Environment]::ExpandEnvironmentVariables("$($root.VirtualDirectories['/'].PhysicalPath)")
        $wc = Join-Path $phys 'web.config'
        $cond.webconfig_present = Test-Path -LiteralPath $wc
        if ($cond.webconfig_present -and $Fso) {
            $f = $Fso.GetFile($wc)
            $cond.webconfig_has_short_name = ("$($f.ShortName)" -ne "$($f.Name)")
        }
    } catch { }
    try {
        $cfg = $Sm.GetWebConfiguration($Site.Name, '/')
        try { $cond.run_all_managed_modules = [bool]$cfg.GetSection('system.webServer/modules').GetAttributeValue('runAllManagedModulesForAllRequests') } catch { }
        try {
            $mk = $cfg.GetSection('system.web/machineKey')
            $vk = "$($mk.GetAttributeValue('validationKey'))"
            $cond.explicit_machine_key_in_site = ([bool]$mk.IsLocallyStored -and -not ($vk -like 'AutoGenerate*'))
            Remove-Variable vk -ErrorAction SilentlyContinue
        } catch { }
        try {
            $seq = $cfg.GetSection('system.webServer/security/requestFiltering').GetCollection('denyUrlSequences')
            $cond.deny_tilde_sequence = [bool](@($seq | Where-Object { "$($_.GetAttributeValue('sequence'))" -eq '~' }).Count)
        } catch { }
    } catch { }
    $cond
}

function Get-Inventory {
    $errors = New-Object System.Collections.Generic.List[string]
    $inv = [ordered]@{ collected_utc = (Get-Date).ToUniversalTime().ToString('o') }

    $inv.elevated = $false
    try {
        $inv.elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { $errors.Add("elevation check failed: $($_.Exception.Message)") }
    $inv.is_wow64_process = ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
    if ($inv.is_wow64_process) { $errors.Add('running in 32-bit PowerShell on 64-bit Windows: registry and System32 are redirected; rerun from 64-bit PowerShell') }
    $inv.ps_version = "$($PSVersionTable.PSVersion)"

    # Host identity
    $fqdn = $env:COMPUTERNAME
    try {
        $gp = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        if ($gp.DomainName) { $fqdn = "$($gp.HostName).$($gp.DomainName)" } else { $fqdn = $gp.HostName }
    } catch { }
    $inv.hostname = $env:COMPUTERNAME
    $inv.fqdn = $fqdn

    # Operating system
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = Get-RegValue $cv 'CurrentBuildNumber'
    $ubr = Get-RegValue $cv 'UBR'
    $display = Get-RegValue $cv 'DisplayVersion'
    if (-not $display) { $display = Get-RegValue $cv 'ReleaseId' }
    $inv.os = [ordered]@{
        caption           = $null
        product_name      = Get-RegValue $cv 'ProductName'
        display_version   = $display
        build             = $(if ($build) { [int]$build } else { $null })
        ubr               = $(if ($null -ne $ubr) { [int]$ubr } else { $null })
        installation_type = Get-RegValue $cv 'InstallationType'
        edition_id        = Get-RegValue $cv 'EditionID'
        product_type      = $null
        architecture      = $env:PROCESSOR_ARCHITECTURE
    }
    $inv.last_boot_utc = $null
    try {
        $w = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $inv.os.caption = "$($w.Caption)".Trim()
        $inv.os.product_type = [int]$w.ProductType
        if ($w.LastBootUpTime) { $inv.last_boot_utc = ([datetime]$w.LastBootUpTime).ToUniversalTime().ToString('o') }
    } catch { $errors.Add("Win32_OperatingSystem query failed: $($_.Exception.Message)") }

    # .NET Framework
    $ndp4 = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $rel = Get-RegValue $ndp4 'Release'
    $inv.dotnet = [ordered]@{
        v4_release    = $(if ($null -ne $rel) { [int]$rel } else { $null })
        v4_name       = Get-DotNetName $rel
        v4_version    = Get-RegValue $ndp4 'Version'
        v35_installed = ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install') -eq 1)
    }

    # Installed updates (supporting evidence only)
    $inv.hotfixes = @()
    $inv.hotfix_query_ok = $false
    try {
        $inv.hotfixes = @(Get-HotFix -ErrorAction Stop | ForEach-Object {
                $on = $null
                try { if ($_.InstalledOn) { $on = ([datetime]$_.InstalledOn).ToString('yyyy-MM-dd') } } catch { }
                [ordered]@{ id = "$($_.HotFixID)"; installed_on = $on; description = "$($_.Description)" }
            })
        $inv.hotfix_query_ok = $true
    } catch { $errors.Add("Get-HotFix failed: $($_.Exception.Message)") }

    # System.Web.dll copies (Framework folders and both GACs) for NemesIIS
    $inv.system_web = @()
    $inv.system_web_query_ok = Test-Path -LiteralPath "$env:WINDIR\Microsoft.NET"
    $swPaths = @("$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
        "$env:WINDIR\assembly\GAC_*\System.Web\*\System.Web.dll")
    try {
        $inv.system_web = @(Get-ChildItem -Path $swPaths -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{ path = $_.FullName; version = Get-FileVersionString $_; last_write_utc = $_.LastWriteTimeUtc.ToString('o') }
            })
    } catch { $inv.system_web_query_ok = $false; $errors.Add("System.Web.dll enumeration failed: $($_.Exception.Message)") }

    # HTTP.sys for IIS2Bleed
    $hp = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $httpSysFile = "$env:WINDIR\System32\drivers\http.sys"
    $hsv = $null
    try { $hsv = Get-FileVersionString (Get-Item -LiteralPath $httpSysFile -ErrorAction Stop) } catch { $errors.Add("http.sys version unreadable: $($_.Exception.Message)") }
    $inv.http_sys = [ordered]@{
        file_version           = $hsv
        enable_http2_tls       = Get-RegValue $hp 'EnableHttp2Tls'
        enable_http2_cleartext = Get-RegValue $hp 'EnableHttp2Cleartext'
        enable_http3           = Get-RegValue $hp 'EnableHttp3'
        enable_alt_svc         = Get-RegValue $hp 'EnableAltSvc'
    }

    # 8.3 short-name creation policy (0 = all volumes, 1 = disabled, 2 = per volume, 3 = disabled except system volume)
    $inv.ntfs_8dot3 = [ordered]@{ registry_value = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisable8dot3NameCreation' }

    # Pending restart indicators. File names are inspected in memory and only booleans are exported.
    $pfro = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
    $pfroText = (@($pfro) | Where-Object { $_ }) -join "`n"
    $inv.reboot = [ordered]@{
        cbs_reboot_pending                = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        wu_reboot_required                = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        pending_file_rename               = ($pfroText.Length -gt 0)
        pending_rename_affects_http_sys   = ($pfroText -match '\\drivers\\http\.sys')
        pending_rename_affects_system_web = ($pfroText -match 'System\.Web(\.ni)?\.dll')
    }
    Remove-Variable pfro, pfroText -ErrorAction SilentlyContinue

    # IIS
    $iisKey = 'HKLM:\SOFTWARE\Microsoft\InetStp'
    $installed = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
    $comp = $null
    try { $comp = Get-ItemProperty -LiteralPath "$iisKey\Components" -ErrorAction Stop } catch { }
    $aspnet = @()
    if ($comp) { $aspnet = @('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility' | Where-Object { $comp.$_ -eq 1 }) }
    $svcState = $null
    if ($installed) { try { $svcState = "$((Get-Service -Name W3SVC -ErrorAction Stop).Status)" } catch { $svcState = 'UNREADABLE' } }
    $maj = Get-RegValue $iisKey 'MajorVersion'; $min = Get-RegValue $iisKey 'MinorVersion'
    $inv.iis = [ordered]@{
        installed         = $installed
        version           = $(if ($null -ne $maj) { "$maj.$min" } else { $null })
        w3svc_state       = $svcState
        aspnet_components = $aspnet
        aspnet_handlers   = $null
        app_pools         = @()
        sites             = @()
        config_read_ok    = $false
        config_error      = $null
    }
    if ($installed) {
        try {
            Add-Type -Path "$env:WINDIR\System32\inetsrv\Microsoft.Web.Administration.dll" -ErrorAction Stop
            $sm = $null
            try {
                # Read-only constructor (IIS 10 Microsoft.Web.Administration); falls back to the default constructor.
                $sm = New-Object Microsoft.Web.Administration.ServerManager -ArgumentList $true, "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
            } catch { $sm = New-Object Microsoft.Web.Administration.ServerManager }
            try {
                $handlers = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
                $inv.iis.aspnet_handlers = @($handlers | Where-Object { "$($_['type'])" -like 'System.Web.UI.PageHandlerFactory*' -or "$($_['scriptProcessor'])" -like '*aspnet_isapi.dll' }).Count
            } catch { }

            $pools = @{}
            $inv.iis.app_pools = @(foreach ($p in $sm.ApplicationPools) {
                    $state = $null; try { $state = "$($p.State)" } catch { $state = 'UNREADABLE' }
                    $pools[$p.Name] = $p
                    [ordered]@{ name = $p.Name; clr = "$($p.ManagedRuntimeVersion)"; pipeline = "$($p.ManagedPipelineMode)"
                        enable_32bit = [bool]$p.Enable32BitAppOnWin64; state = $state }
                })

            $fso = $null
            try { $fso = New-Object -ComObject Scripting.FileSystemObject } catch { }
            $inv.iis.sites = @(foreach ($s in $sm.Sites) {
                    $state = $null; try { $state = "$($s.State)" } catch { $state = 'UNREADABLE' }
                    $bindings = @(foreach ($b in $s.Bindings) {
                            $flags = $null
                            try { $flags = [int]$b.GetAttributeValue('sslFlags') } catch { }
                            $port = $null; $hostHeader = $null
                            if ("$($b.BindingInformation)" -match '^(.*):(\d+):(.*)$') { $port = [int]$Matches[2]; $hostHeader = $Matches[3] }
                            [ordered]@{ protocol = "$($b.Protocol)"; port = $port; host = $hostHeader; ssl_flags = $flags
                                http2_disabled = $(if ($null -ne $flags) { [bool]($flags -band 4) } else { $null })
                                quic_disabled  = $(if ($null -ne $flags) { [bool]($flags -band 16) } else { $null }) }
                        })
                    $apps = @(foreach ($a in $s.Applications) {
                            $clr = 'MISSING_POOL'
                            if ($pools.ContainsKey($a.ApplicationPoolName)) { $clr = "$($pools[$a.ApplicationPoolName].ManagedRuntimeVersion)" }
                            [ordered]@{ path = $a.Path; app_pool = $a.ApplicationPoolName; clr = $clr
                                conditions = (Get-AppConditions $sm $s.Name $a) }
                        })
                    [ordered]@{ name = $s.Name; state = $state; bindings = $bindings; applications = $apps
                        iis2bleed_conditions = (Get-SiteRouteConditions $sm $s $fso) }
                })
            $inv.iis.config_read_ok = $true
        } catch {
            $inv.iis.config_error = "$($_.Exception.Message)"
            $errors.Add("IIS configuration unreadable: $($_.Exception.Message)")
        }
    }

    # Running IIS worker processes: an old System.Web stays loaded until the worker restarts.
    $inv.w3wp = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue | ForEach-Object {
            $p = $_
            $start = $null; try { $start = $p.StartTime.ToUniversalTime().ToString('o') } catch { }
            $bits = 64
            $path = $null; try { $path = $p.Path } catch { }
            if (-not [Environment]::Is64BitOperatingSystem -or ($path -like '*\SysWOW64\*')) { $bits = 32 }
            $versions = $null; $readable = $false
            try {
                $mods = @($p.Modules | ForEach-Object { $_.FileName })
                # A 64-bit PowerShell cannot list modules of a 32-bit (WOW64) worker.
                if ($mods.Count -gt 0 -and -not ($bits -eq 32 -and [Environment]::Is64BitProcess)) {
                    $readable = $true
                    $versions = @($mods | Where-Object { $_ -match '\\System\.Web(\.ni)?\.dll$' } | ForEach-Object {
                            try { Get-FileVersionString (Get-Item -LiteralPath $_ -ErrorAction Stop) } catch { 'UNREADABLE' } })
                }
            } catch { }
            [ordered]@{ pid = $p.Id; start_utc = $start; bitness = $bits; modules_readable = $readable; system_web_versions = $versions }
        })

    $inv.errors = $errors
    $inv
}

# ------------------------------------------------------------------------------------------
# Evaluation (pure: works on live inventory or a JSON fixture)
# ------------------------------------------------------------------------------------------
function Get-FormsExposure($Inv) {
    $forms = @(); $formsWithRules = @(); $machineKey = @()
    foreach ($s in @($Inv.iis.sites)) {
        if (-not $s) { continue }
        foreach ($a in @($s.applications)) {
            if (-not $a) { continue }
            $c = $a.conditions
            if (-not $c) { continue }
            $name = "$($s.name)$(if ("$($a.path)" -ne '/') { $a.path })"
            if ($c.forms_auth -eq $true) {
                $forms += $name
                if ($c.webconfig_deny_rules -eq $true -or $c.webconfig_location_rules -eq $true -or $c.url_authorization_deny_rules -eq $true) { $formsWithRules += $name }
            }
            if ($c.explicit_machine_key -eq $true) { $machineKey += $name }
        }
    }
    $ctx = [ordered]@{
        iis_installed                     = [bool]$Inv.iis.installed
        aspnet_features                   = @(Get-NonNull $Inv.iis.aspnet_components)
        forms_auth_apps                   = $forms
        forms_auth_apps_with_access_rules = $formsWithRules
        apps_with_explicit_machine_key    = $machineKey
        summary                           = ''
    }
    if (-not $Inv.iis.installed) { $ctx.summary = 'IIS not installed' }
    elseif (-not $Inv.iis.config_read_ok) { $ctx.summary = 'IIS installed; configuration could not be read, so Forms authentication use is unknown' }
    else {
        $parts = @("$($forms.Count) IIS application(s) use Forms authentication")
        if ($formsWithRules.Count -gt 0) { $parts += "with configuration-based access rules: $($formsWithRules -join ', ') (the conditions the flaw needs)" }
        elseif ($forms.Count -gt 0) { $parts += "none with access rules in their own web.config (rules may be inherited from a parent)" }
        if ($machineKey.Count -gt 0) { $parts += "explicit machineKey in: $($machineKey -join ', ') (rotate if compromise is suspected)" }
        $ctx.summary = $parts -join '; '
    }
    $ctx
}

function Get-Cve105519Assessment($Inv) {
    $v = New-Verdict 'CVE-2026-105519' 'IIS path-equivalence access bypass'
    $v.limitations.Add('Patch status is derived from the running OS build (UBR); Windows cumulative updates include earlier fixes')
    $v.limitations.Add('Forms authentication and access rules are read per IIS application; rules inherited from machine-level or parent configuration files are only partly visible')
    $build = 0; if ($Inv.os.build) { $build = [int]$Inv.os.build }
    $ubr = $null; if ($null -ne $Inv.os.ubr -and "$($Inv.os.ubr)" -ne '') { $ubr = [int]$Inv.os.ubr }
    $hot = Get-HotfixIds $Inv
    $v.exposure = Get-FormsExposure $Inv

    if ($Inv.is_wow64_process) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Collected from 32-bit PowerShell on 64-bit Windows; rerun from 64-bit PowerShell'; return $v }
    if (-not $build) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Windows build number could not be read'; return $v }
    $v.evidence.os_build = "$build.$ubr"

    if ($Inv.iis.installed -eq $false) {
        Set-Verdict $v 'NOT_APPLICABLE_VERIFIED' 'MEDIUM' 'IIS (W3SVC) is not installed; CVE-2026-105519 is a flaw in IIS. Install the update anyway in case IIS is added later'
        return $v
    }

    $row = Select-FixRow $Cve105519Fix $Inv $build $v
    if ($v.reasons.Count -gt 0) { return $v }
    if (-not $row) {
        Set-Verdict $v 'UNKNOWN' 'LOW' "Windows build $build is not listed by Microsoft for CVE-2026-105519 (as of 10 December 2026) and no update exists for it. Unlisted is not the same as unaffected: if IIS serves ASP.NET applications with Forms authentication, treat the server as exposed and plan an upgrade or isolation"
        return $v
    }
    $v.evidence.product = $row.Label
    $v.evidence.fixed_build = "$build.$($row.Ubr)"
    $v.expected_kbs.Add($row.KB)
    if ($row.HotpatchKB) { $v.expected_kbs.Add($row.HotpatchKB) }
    $v.evidence.installed_fix_kbs = @($v.expected_kbs | Where-Object { $hot.ContainsKey($_) })
    $v.evidence.hotfix_query_ok = [bool]$Inv.hotfix_query_ok
    if ($null -eq $ubr) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Update build revision (UBR) could not be read'; return $v }

    $pendingAny = [bool]($Inv.reboot.cbs_reboot_pending -or $Inv.reboot.wu_reboot_required)
    if ($ubr -ge $row.Ubr) {
        # Microsoft: not protected until the restart completes. If the fix KB was installed after the last boot,
        # the running system has not yet restarted into it.
        $kbOn = $null; if ($hot.ContainsKey($row.KB)) { $kbOn = ConvertTo-UtcDate $hot[$row.KB] }
        $boot = ConvertTo-UtcDate $Inv.last_boot_utc
        if ($kbOn -and $boot -and $boot.Date -lt $kbOn.Date) {
            Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "Build $build.$ubr is at or above the fixed build $build.$($row.Ubr), but $($row.KB) was installed on $($kbOn.ToString('yyyy-MM-dd')), after the last restart ($($boot.ToString('yyyy-MM-dd'))); restart to complete the fix"
        } else {
            Set-Verdict $v 'PATCHED_VERIFIED' 'HIGH' "Running build $build.$ubr is at or above the fixed build $build.$($row.Ubr) ($($row.KB) or a later cumulative update)"
        }
        return $v
    }
    if ($row.HotpatchUbr -and ($ubr -eq $row.HotpatchUbr -or ($ubr -gt $row.HotpatchUbr -and $hot.ContainsKey($row.HotpatchKB)))) {
        Set-Verdict $v 'PATCHED_VERIFIED' 'HIGH' "Running build $build.$ubr matches the hotpatch fixed build $build.$($row.HotpatchUbr) ($($row.HotpatchKB), no restart required)"
        return $v
    }
    $kb = $hot.ContainsKey($row.KB) -or ($row.HotpatchKB -and $hot.ContainsKey($row.HotpatchKB))
    if ($kb -and $pendingAny) {
        Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "Fix update is installed but the running build $build.$ubr is below $build.$($row.Ubr) and a restart is pending; the server is not protected until it restarts"
    } elseif ($kb) {
        Set-Verdict $v 'UNKNOWN' 'LOW' "Fix update is listed as installed but the running build $build.$ubr is below $build.$($row.Ubr) and no restart is pending; investigate the servicing state"
    } else {
        Set-Verdict $v 'VULNERABLE_UNPATCHED' 'HIGH' "Running build $build.$ubr is below the fixed build $build.$($row.Ubr); install $($row.KB) (out-of-band, 10 December 2026) or a later cumulative update and restart"
        if ($pendingAny) { $v.reasons.Add('A restart is pending; an update may be staged. Rerun after restarting') }
        if ($v.exposure.forms_auth_apps_with_access_rules.Count -gt 0) { $v.reasons.Add("Exposure: Forms authentication with configuration-based access rules on $($v.exposure.forms_auth_apps_with_access_rules -join ', ')") }
    }
    return $v
}

function Get-NemesIISAssessment($Inv) {
    $v = New-Verdict 'CVE-2026-142748' 'NemesIIS'
    $v.limitations.Add('Patch status reflects System.Web.dll file versions on disk and in running IIS workers; other hosts of the ASP.NET runtime compilation pipeline are not enumerated')
    $build = 0; if ($Inv.os.build) { $build = [int]$Inv.os.build }
    $hot = Get-HotfixIds $Inv

    # Exposure context (does not change the patch verdict)
    $aspnetApps = 0
    foreach ($s in @($Inv.iis.sites)) {
        if ($s -and "$($s.state)" -eq 'Started') { $aspnetApps += @(@($s.applications) | Where-Object { "$($_.clr)" -match '^v[24]' }).Count }
    }
    $aspFeatures = @(Get-NonNull $Inv.iis.aspnet_components)
    $v.exposure = [ordered]@{
        iis_installed                 = [bool]$Inv.iis.installed
        aspnet_features               = $aspFeatures
        aspnet_handlers               = $Inv.iis.aspnet_handlers
        started_aspnet_framework_apps = $(if ($Inv.iis.config_read_ok) { $aspnetApps } else { $null })
        summary                       = ''
    }
    if (-not $Inv.iis.installed) { $v.exposure.summary = 'IIS not installed: low network exposure, but the vulnerable component is still present if unpatched' }
    elseif ($aspFeatures.Count -eq 0 -and -not $Inv.iis.aspnet_handlers) { $v.exposure.summary = 'IIS installed without ASP.NET features or handlers' }
    else { $v.exposure.summary = "IIS with ASP.NET installed; $($v.exposure.started_aspnet_framework_apps) started application(s) use a .NET Framework app pool" }

    if ($Inv.is_wow64_process) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Collected from 32-bit PowerShell on 64-bit Windows; rerun from 64-bit PowerShell'; return $v }
    if (-not $build) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Windows build number could not be read'; return $v }
    $v.evidence.os_build = "$build.$($Inv.os.ubr)"

    if ($NemesIISNoFixBuilds -contains $build) {
        Set-Verdict $v 'NO_VENDOR_FIX_AVAILABLE' 'HIGH' "Windows build $build (Server 2012 / 2012 R2) is affected according to CERT-EU and the researchers, and Microsoft lists no security update for it"
        return $v
    }
    $row = $NemesIISFix[$build]
    if (-not $row) {
        if ($build -lt 9200) { Set-Verdict $v 'UNKNOWN' 'LOW' "Windows build $build is out of support and not listed by Microsoft; no vendor fix exists. Treat as exposed if ASP.NET is in use" }
        else { Set-Verdict $v 'UNKNOWN' 'LOW' "Windows build $build is not listed by Microsoft for this CVE; patch status cannot be determined" }
        return $v
    }
    if (-not $Inv.system_web_query_ok) { Set-Verdict $v 'UNKNOWN' 'LOW' 'System.Web.dll versions could not be enumerated'; return $v }

    $dlls = @(@($Inv.system_web) | Where-Object { $_ -and $_.version })
    if ($dlls.Count -eq 0) {
        if (-not $Inv.dotnet.v4_release -and -not $Inv.dotnet.v35_installed) {
            Set-Verdict $v 'NOT_APPLICABLE_VERIFIED' 'MEDIUM' 'No System.Web.dll present and .NET Framework is not installed'
        } else {
            Set-Verdict $v 'UNKNOWN' 'LOW' '.NET Framework is installed but no System.Web.dll was found; enumeration may be incomplete'
        }
        return $v
    }

    $components = @()
    $maxWrite = $null
    foreach ($d in $dlls) {
        $ver = ConvertTo-VersionOrNull $d.version
        $branch = $null; if ($ver) { $branch = Get-SystemWebBranch $ver }
        $fix = $null; if ($branch) { $fix = $row[$branch] }
        $status = 'UNRECOGNISED_VERSION'
        if ($ver -and $fix) {
            if ($ver -ge [version]$fix.Fixed) { $status = 'PATCHED' } else { $status = 'VULNERABLE' }
            foreach ($kb in $fix.KBs) { if (-not $v.expected_kbs.Contains($kb)) { $v.expected_kbs.Add($kb) } }
        } elseif ($ver -and $branch) { $status = 'NO_FIX_FOR_BRANCH' }
        $lw = ConvertTo-UtcDate $d.last_write_utc
        if ($lw -and (-not $maxWrite -or $lw -gt $maxWrite)) { $maxWrite = $lw }
        $components += [ordered]@{ path = $d.path; version = $d.version; branch = $branch
            fixed_version = $(if ($fix) { $fix.Fixed } else { $null }); kbs = $(if ($fix) { @($fix.KBs) } else { @() }); status = $status }
    }
    $v.evidence.system_web = $components
    $v.evidence.installed_fix_kbs = @($v.expected_kbs | Where-Object { $hot.ContainsKey($_) })
    $v.evidence.hotfix_query_ok = [bool]$Inv.hotfix_query_ok

    $vulnerable = @($components | Where-Object { $_.status -eq 'VULNERABLE' })
    if ($vulnerable.Count -gt 0) {
        $kbInstalled = $false
        foreach ($c in $vulnerable) { foreach ($kb in $c.kbs) { if ($hot.ContainsKey($kb)) { $kbInstalled = $true } } }
        $pending = [bool]($Inv.reboot.cbs_reboot_pending -or $Inv.reboot.wu_reboot_required -or $Inv.reboot.pending_rename_affects_system_web)
        $list = ($vulnerable | ForEach-Object { "$($_.version) < $($_.fixed_version)" } | Select-Object -Unique) -join ', '
        if ($kbInstalled -and $pending) {
            Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "Fix update is installed and a restart is pending; on-disk System.Web.dll still below fixed version ($list)"
        } else {
            Set-Verdict $v 'VULNERABLE_UNPATCHED' 'HIGH' "System.Web.dll below the fixed version: $list; install the December 2026 .NET Framework security update ($($v.expected_kbs -join ', ')) and restart"
            if ($kbInstalled) { $v.reasons.Add('A fix KB is listed as installed but files are still old and no restart is pending; investigate the servicing state') }
            elseif ($pending) { $v.reasons.Add('A restart is pending; an update may be staged. Rerun after restarting') }
        }
        return $v
    }
    $nofix = @($components | Where-Object { $_.status -ne 'PATCHED' })
    if ($nofix.Count -gt 0) {
        Set-Verdict $v 'UNKNOWN' 'LOW' ("System.Web.dll version(s) not covered by the Microsoft fix list for this OS: " + (($nofix | ForEach-Object { $_.version }) -join ', '))
        return $v
    }

    # Every copy on disk is fixed. Check running IIS workers for an older System.Web still loaded.
    $stale = @(); $uninspectable = @()
    foreach ($w in @($Inv.w3wp)) {
        if (-not $w) { continue }
        $checked = $false
        if ($w.modules_readable) {
            $checked = $true
            foreach ($lv in @($w.system_web_versions)) {
                $lver = ConvertTo-VersionOrNull $lv
                if (-not $lver) { continue }
                $b = Get-SystemWebBranch $lver
                if ($b -and $row[$b] -and $lver -lt [version]$row[$b].Fixed) { $stale += $w.pid }
            }
        } elseif ($w.start_utc -and $maxWrite) {
            $st = ConvertTo-UtcDate $w.start_utc
            if ($st) {
                $checked = $true
                if ($st -lt $maxWrite) { $stale += $w.pid }
            }
        }
        if (-not $checked) { $uninspectable += $w.pid }
    }
    $v.evidence.stale_worker_pids = @($stale | Select-Object -Unique)
    if ($stale.Count -gt 0) {
        Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "All System.Web.dll files are fixed, but IIS worker process(es) $(($stale | Select-Object -Unique) -join ', ') still run an older copy or started before the update; recycle the application pools or restart"
    } elseif ($uninspectable.Count -gt 0) {
        Set-Verdict $v 'UNKNOWN' 'LOW' "All System.Web.dll files are fixed, but running IIS worker process(es) $($uninspectable -join ', ') could not be inspected; rerun elevated"
    } else {
        Set-Verdict $v 'PATCHED_VERIFIED' 'HIGH' ("All System.Web.dll copies are at or above the fixed version (" + (($components | ForEach-Object { "$($_.version)>=$($_.fixed_version)" } | Select-Object -Unique) -join ', ') + ')')
    }
    return $v
}

function Get-IIS2BleedAssessment($Inv) {
    $v = New-Verdict 'CVE-2026-145705' 'IIS2Bleed'
    $v.limitations.Add('Patch status is derived from the running OS build (UBR); Windows cumulative updates include earlier fixes')
    $v.limitations.Add('Per-binding HTTP/2 settings made with netsh (not IIS) are not read')
    $build = 0; if ($Inv.os.build) { $build = [int]$Inv.os.build }
    $ubr = $null; if ($null -ne $Inv.os.ubr -and "$($Inv.os.ubr)" -ne '') { $ubr = [int]$Inv.os.ubr }
    $hot = Get-HotfixIds $Inv

    # Exposure context: protocol and web.config route conditions (booleans only).
    $h2tls = $Inv.http_sys.enable_http2_tls
    $h3 = $Inv.http_sys.enable_http3
    $httpsBindings = @(); $h2Bindings = 0
    foreach ($s in @($Inv.iis.sites)) { foreach ($b in @($s.bindings)) { if ($b -and "$($b.protocol)" -eq 'https') { $httpsBindings += $b; if (-not $b.http2_disabled) { $h2Bindings++ } } } }
    $routeSites = @(@($Inv.iis.sites) | Where-Object { $_ -and $_.iis2bleed_conditions -and $_.iis2bleed_conditions.webconfig_has_short_name -eq $true -and $_.iis2bleed_conditions.run_all_managed_modules -ne $true } | ForEach-Object { $_.name })
    $keySites = @(@($Inv.iis.sites) | Where-Object { $_ -and $_.iis2bleed_conditions -and $_.iis2bleed_conditions.explicit_machine_key_in_site -eq $true } | ForEach-Object { $_.name })
    $http2On = ($build -ge $HttpSysHttp2MinBuild) -and ($null -eq $h2tls -or [int]$h2tls -ne 0)
    $http3On = ($null -ne $h3 -and [int]$h3 -eq 1)
    $v.exposure = [ordered]@{
        http2_tls_enabled                     = $http2On
        http2_tls_registry                    = $(if ($null -eq $h2tls) { 'not set (OS default: enabled)' } else { [int]$h2tls })
        http2_cleartext_registry              = $(if ($null -eq $Inv.http_sys.enable_http2_cleartext) { 'not set (OS default)' } else { [int]$Inv.http_sys.enable_http2_cleartext })
        http3_enabled                         = $http3On
        https_bindings                        = $httpsBindings.Count
        https_bindings_http2_allowed          = $h2Bindings
        ntfs_8dot3_policy                     = $Inv.ntfs_8dot3.registry_value
        sites_webconfig_route_conditions      = $routeSites
        sites_with_explicit_machine_key       = $keySites
        interim_mitigation_protocols_disabled = (-not $http2On -and -not $http3On -and $build -ge $HttpSysHttp2MinBuild)
        summary                               = ''
    }
    $parts = @("HTTP/2 over TLS $(if ($http2On) { 'enabled' } else { 'disabled' })", "HTTP/3 $(if ($http3On) { 'enabled' } else { 'not enabled' })",
        "$($httpsBindings.Count) IIS https binding(s), $h2Bindings allowing HTTP/2")
    if ($routeSites.Count -gt 0) { $parts += "web.config short-name route conditions on site(s): $($routeSites -join ', ')" }
    if ($keySites.Count -gt 0) { $parts += "explicit machineKey in site web.config: $($keySites -join ', ') (rotate after patching)" }
    $v.exposure.summary = $parts -join '; '

    if ($Inv.is_wow64_process) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Collected from 32-bit PowerShell on 64-bit Windows; rerun from 64-bit PowerShell'; return $v }
    if (-not $build) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Windows build number could not be read'; return $v }
    $v.evidence.os_build = "$build.$ubr"
    $v.evidence.http_sys_file_version = $Inv.http_sys.file_version

    if ($build -lt $HttpSysHttp2MinBuild) {
        Set-Verdict $v 'NOT_APPLICABLE_VERIFIED' 'MEDIUM' "Windows build $build predates HTTP/2 support in HTTP.sys; the flaw is in the HTTP/2/HTTP/3 range-response path and Microsoft does not list this version"
        return $v
    }
    $row = Select-FixRow $IIS2BleedFix $Inv $build $v
    if ($v.reasons.Count -gt 0) { return $v }
    if (-not $row) {
        Set-Verdict $v 'UNKNOWN' 'LOW' "Windows build $build is not listed by Microsoft for this CVE, but its HTTP.sys supports HTTP/2. Unlisted is not the same as unaffected (the researchers did not examine it)"
        return $v
    }
    $v.evidence.product = $row.Label
    $v.evidence.fixed_build = "$build.$($row.Ubr)"
    $v.expected_kbs.Add($row.KB)
    if ($row.HotpatchKB) { $v.expected_kbs.Add($row.HotpatchKB) }
    $v.evidence.installed_fix_kbs = @($v.expected_kbs | Where-Object { $hot.ContainsKey($_) })
    if ($null -eq $ubr) { Set-Verdict $v 'UNKNOWN' 'LOW' 'Update build revision (UBR) could not be read'; return $v }

    $hsv = ConvertTo-VersionOrNull $Inv.http_sys.file_version
    if ($hsv) { $v.evidence.http_sys_at_or_above_fixed = ($hsv.Build -eq $build -and $hsv.Revision -ge $row.Ubr) }
    $pendingHttp = [bool]$Inv.reboot.pending_rename_affects_http_sys
    $pendingAny = [bool]($Inv.reboot.cbs_reboot_pending -or $Inv.reboot.wu_reboot_required -or $pendingHttp)

    if ($ubr -ge $row.Ubr) {
        if ($pendingHttp) { Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "Running build $build.$ubr is at or above the fixed build $build.$($row.Ubr), but a replacement http.sys is waiting for a restart" }
        else { Set-Verdict $v 'PATCHED_VERIFIED' 'HIGH' "Running build $build.$ubr is at or above the fixed build $build.$($row.Ubr) ($($row.KB) or a later cumulative update)" }
        return $v
    }
    if ($row.HotpatchUbr -and ($ubr -eq $row.HotpatchUbr -or ($ubr -gt $row.HotpatchUbr -and $hot.ContainsKey($row.HotpatchKB)))) {
        Set-Verdict $v 'PATCHED_VERIFIED' 'HIGH' "Running build $build.$ubr matches the hotpatch fixed build $build.$($row.HotpatchUbr) ($($row.HotpatchKB))"
        return $v
    }
    $kb = $hot.ContainsKey($row.KB) -or ($row.HotpatchKB -and $hot.ContainsKey($row.HotpatchKB))
    if ($kb -and $pendingAny) {
        Set-Verdict $v 'PATCHED_PENDING_RESTART' 'HIGH' "Fix update is installed but the running build $build.$ubr is below $build.$($row.Ubr) and a restart is pending"
    } elseif ($kb) {
        Set-Verdict $v 'UNKNOWN' 'LOW' "Fix update is listed as installed but the running build $build.$ubr is below $build.$($row.Ubr) and no restart is pending; investigate the servicing state"
    } else {
        Set-Verdict $v 'VULNERABLE_UNPATCHED' 'HIGH' "Running build $build.$ubr is below the fixed build $build.$($row.Ubr); install $($row.KB) or a later cumulative update"
        if ($pendingAny) { $v.reasons.Add('A restart is pending; an update may be staged. Rerun after restarting') }
        if ($v.exposure.interim_mitigation_protocols_disabled) { $v.reasons.Add('Interim mitigation in place: HTTP/2 and HTTP/3 are disabled in HTTP.sys') }
    }
    return $v
}

# ------------------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------------------
$mode = 'live'
if ($InventoryFile) {
    $mode = 'inventory_file'
    $loaded = Get-Content -LiteralPath $InventoryFile -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($loaded.PSObject.Properties.Name -contains 'inventory') {
        $inv = $loaded.inventory
        if (-not $Customer -and $loaded.customer) { $Customer = "$($loaded.customer)" }
        if ($AssetUrl.Count -eq 0 -and $loaded.asset_urls) { $AssetUrl = @($loaded.asset_urls) }
    } else { $inv = $loaded }
} else {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { Write-Error 'Live mode only runs on Windows. Use -InventoryFile to evaluate a saved inventory.'; exit 3 }
    $inv = Get-Inventory
}

$all = @((Get-Cve105519Assessment $inv), (Get-NemesIISAssessment $inv), (Get-IIS2BleedAssessment $inv))
if ($mode -eq 'live' -and -not $inv.elevated) {
    foreach ($x in $all) { $x.limitations.Add('Not run elevated: some evidence (IIS configuration, worker processes, update list) may be missing') }
}
$assessments = [ordered]@{}
foreach ($x in $all) { $assessments[$x.cve] = $x }

$verdicts = @($all | ForEach-Object { $_.verdict })
$exitCode = 0
if ($verdicts -contains 'VULNERABLE_UNPATCHED' -or $verdicts -contains 'NO_VENDOR_FIX_AVAILABLE') { $exitCode = 1 }
elseif ($verdicts -contains 'UNKNOWN') { $exitCode = 3 }
elseif ($verdicts -contains 'PATCHED_PENDING_RESTART') { $exitCode = 2 }
$overall = @{ 0 = 'ALL_PATCHED_OR_NOT_APPLICABLE'; 1 = 'ACTION_REQUIRED'; 2 = 'RESTART_REQUIRED'; 3 = 'INCOMPLETE_EVIDENCE' }[$exitCode]

$result = [ordered]@{
    schema          = 'iis_patch_check/3'
    tool            = 'iis_patch_check.ps1'
    tool_name       = $ToolName
    tool_vendor     = $ToolVendor
    tool_version    = $ToolVersion
    generated_utc   = (Get-Date).ToUniversalTime().ToString('o')
    mode            = $mode
    customer        = $Customer
    asset_urls      = @($AssetUrl)
    host            = [ordered]@{ hostname = $inv.hostname; fqdn = $inv.fqdn }
    fix_data_source = $FixDataSource
    overall         = [ordered]@{ status = $overall; exit_code = $exitCode }
    assessments     = $assessments
    inventory       = $inv
}
$jsonText = $result | ConvertTo-Json -Depth 12

if ($OutputFile) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    [System.IO.File]::WriteAllText($full, $jsonText, (New-Object System.Text.UTF8Encoding $false))
}
if ($Json) { Write-Output $jsonText }
if (-not $Quiet) {
    $os = "$($inv.os.caption)"; if (-not $os) { $os = "$($inv.os.product_name)" }
    Write-Host ''
    Write-Host "$ToolName $ToolVersion  (read-only: nothing on this server is changed)"
    Write-Host 'CVE-2026-105519 (IIS path-equivalence), CVE-2026-142748 (NemesIIS), CVE-2026-145705 (IIS2Bleed)'
    Write-Host ''
    Write-Host "Host      : $($inv.hostname) ($($inv.fqdn))"
    Write-Host "OS        : $os build $($inv.os.build).$($inv.os.ubr)"
    Write-Host "IIS       : $(if ($inv.iis.installed) { "installed $($inv.iis.version), W3SVC $($inv.iis.w3svc_state)" } else { 'not installed' })"
    Write-Host ".NET 4.x  : $($inv.dotnet.v4_name)   .NET 3.5: $($inv.dotnet.v35_installed)"
    Write-Host "Elevated  : $($inv.elevated)   Mode: $mode"
    foreach ($x in $all) {
        Write-Host ''
        Write-Host ("{0} ({1}): {2} (confidence {3})" -f $x.cve, $x.name, $x.verdict, $x.confidence)
        foreach ($r in $x.reasons) { Write-Host "   - $r" }
        if ($x.expected_kbs.Count -gt 0) { Write-Host "   Expected update(s): $($x.expected_kbs -join ', ')" }
        if ($x.exposure.summary) { Write-Host "   Exposure: $($x.exposure.summary)" }
    }
    Write-Host ''
    Write-Host "Overall   : $overall"
    $warnings = @(Get-NonNull $inv.errors)
    if ($warnings.Count -gt 0) { Write-Host ''; Write-Host 'Collection warnings:'; foreach ($e in $warnings) { Write-Host "   ! $e" } }
    if ($OutputFile) { Write-Host ''; Write-Host "JSON written to $OutputFile. Please return this file to CovertSwarm through the agreed secure channel." }
}

exit $exitCode
