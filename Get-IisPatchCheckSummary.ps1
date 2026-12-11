<#
.SYNOPSIS
    CovertSwarm IIS Patch Check: summarise iis_patch_check.ps1 result files into one table / CSV.

.DESCRIPTION
    Reads every iis_patch_check.ps1 JSON result in -Path (files or folders) and prints one row per server with the
    overall status and the verdict for each CVE, worst first. Optionally writes the table to CSV. Read-only apart from
    the CSV you ask for. Works on Windows PowerShell 5.1 and PowerShell 7 (Windows, macOS, Linux).

    Accepts results from iis_patch_check.ps1 2.1.0 (all three CVEs) and 2.0.0 (CVE-2026-105519 only; the other two
    columns then show NOT_CHECKED). Files from 1.0.0 are skipped with a warning.

.PARAMETER Path
    Result files or folders. Default: .\iis-patch-check-results

.PARAMETER CsvPath
    Also write the summary to this CSV file.

.PARAMETER Detail
    Also print the reasons and expected updates for every result that is not patched or not applicable.

.EXAMPLE
    .\Get-IisPatchCheckSummary.ps1 -Path .\results -CsvPath .\summary.csv -Detail

.NOTES
    CovertSwarm IIS Patch Check, version 2.1.0. https://www.covertswarm.com
#>
[CmdletBinding()]
param(
    [string[]]$Path = @('.\iis-patch-check-results'),
    [string]$CsvPath,
    [switch]$Detail
)

$Cves = [ordered]@{ 'CVE-2026-105519' = 'CVE_2026_105519'; 'CVE-2026-142748' = 'NemesIIS'; 'CVE-2026-145705' = 'IIS2Bleed' }
$Rank = @{ 'VULNERABLE_UNPATCHED' = 0; 'NO_VENDOR_FIX_AVAILABLE' = 0; 'UNKNOWN' = 1; 'NOT_CHECKED' = 1; 'PATCHED_PENDING_RESTART' = 2
           'PATCHED_VERIFIED' = 3; 'NOT_APPLICABLE_VERIFIED' = 3 }
$OverallFromRank = @{ 0 = 'ACTION_REQUIRED'; 1 = 'INCOMPLETE_EVIDENCE'; 2 = 'RESTART_REQUIRED'; 3 = 'ALL_PATCHED_OR_NOT_APPLICABLE' }

$files = foreach ($p in $Path) {
    if (Test-Path -LiteralPath $p -PathType Container) { Get-ChildItem -LiteralPath $p -Filter *.json -File }
    elseif (Test-Path -LiteralPath $p) { Get-Item -LiteralPath $p }
    else { Write-Warning "not found: $p" }
}

$rows = New-Object System.Collections.Generic.List[object]
$details = New-Object System.Collections.Generic.List[string]
foreach ($f in @($files)) {
    try { $doc = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { Write-Warning "skipped $($f.Name): not valid JSON"; continue }
    if ($doc.schema -eq 'iis_patch_check/1') { Write-Warning "skipped $($f.Name): produced by version 1.0.0; rerun the current script"; continue }
    if ($doc.schema -notin @('iis_patch_check/2', 'iis_patch_check/3')) { Write-Warning "skipped $($f.Name): not an iis_patch_check result"; continue }

    $os = $doc.inventory.os
    $row = [ordered]@{
        Server   = "$($doc.host.hostname)"
        FQDN     = "$($doc.host.fqdn)"
        Customer = "$($doc.customer)"
        OS       = "$(if ($os.caption) { $os.caption } else { $os.product_name }) $($os.build).$($os.ubr)".Trim()
        Overall  = $null
    }
    $worst = 3; $kbs = @()
    foreach ($cve in $Cves.Keys) {
        $a = $doc.assessments.$cve
        $v = if ($a) { "$($a.verdict)" } else { 'NOT_CHECKED' }
        $row[$Cves[$cve]] = $v
        $r = $Rank[$v]; if ($null -eq $r) { $r = 1 }
        if ($r -lt $worst) { $worst = $r }
        if ($a -and $r -lt 3) {
            if ($r -eq 0 -or $r -eq 2) { $kbs += @($a.expected_kbs) }   # only where an update is missing or awaiting restart
            if ($Detail) {
                $details.Add("$($row.Server)  $cve ($($a.name)): $v")
                foreach ($reason in @($a.reasons)) { $details.Add("    - $reason") }
                if (@($a.expected_kbs).Count) { $details.Add("    expected update(s): $(@($a.expected_kbs) -join ', ')") }
            }
        }
    }
    $row.Overall = if ($doc.overall.status -and $doc.schema -eq 'iis_patch_check/3') { "$($doc.overall.status)" } else { $OverallFromRank[$worst] }
    $row.UpdatesNeeded = (@($kbs | Where-Object { $_ } | Select-Object -Unique) -join ' ')
    $row.Elevated = [bool]$doc.inventory.elevated
    $g = $doc.generated_utc   # PowerShell 7 turns ISO dates into local DateTime values
    $row.Collected = if ($g -is [datetime]) { $g.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$g" }
    $row.ToolVersion = "$($doc.tool_version)"
    $row.File = $f.Name
    $row._rank = $worst
    $rows.Add([pscustomobject]$row)
}

if ($rows.Count -eq 0) { Write-Warning 'No result files found.'; exit 3 }

$sorted = @($rows | Sort-Object _rank, Server | Select-Object -Property * -ExcludeProperty _rank)
$sorted | Format-Table Server, Overall, CVE_2026_105519, NemesIIS, IIS2Bleed, UpdatesNeeded -AutoSize -Wrap | Out-String -Width 250 | Write-Host

$counts = $sorted | Group-Object Overall | Sort-Object Name | ForEach-Object { "$($_.Name): $($_.Count)" }
Write-Host ("{0} server(s). {1}" -f $sorted.Count, ($counts -join '; '))
$notElevated = @($sorted | Where-Object { -not $_.Elevated })
if ($notElevated.Count) { Write-Host "Not run as administrator (results may be incomplete): $(($notElevated | ForEach-Object Server) -join ', ')" }

if ($Detail -and $details.Count) { Write-Host ''; $details | ForEach-Object { Write-Host $_ } }

if ($CsvPath) {
    $csvArgs = @{ LiteralPath = $CsvPath; Encoding = 'UTF8' }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs.NoTypeInformation = $true }
    $sorted | Export-Csv @csvArgs
    Write-Host "CSV written to $CsvPath"
}
