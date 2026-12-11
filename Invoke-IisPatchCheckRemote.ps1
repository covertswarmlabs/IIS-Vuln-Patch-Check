<#
.SYNOPSIS
    CovertSwarm IIS Patch Check: run iis_patch_check.ps1 on several servers over PowerShell remoting.

.DESCRIPTION
    Optional helper for administrators who want to check many servers from one workstation.
    For each server it:
      1. opens a PowerShell remoting (WinRM) session with your current credentials (or -Credential);
      2. copies the text of iis_patch_check.ps1 into a new folder under the remote %TEMP%;
      3. runs it there in a separate 64-bit Windows PowerShell process (read-only, as when run by hand);
      4. returns the JSON result and deletes the temporary folder from the server;
      5. saves the result locally as <ServerName>.json in -OutputFolder.

    The only thing written to each server is the temporary copy of the script and its result, which are removed
    straight away. Nothing is installed and no settings are changed. It needs PowerShell remoting enabled on the servers
    (the default on Windows Server 2012 and later) and an account that is an administrator on them.

    Servers that can't be reached are listed at the end; check those by hand.

.PARAMETER ComputerName
    Server names. Or use -ServerListFile.

.PARAMETER ServerListFile
    Text file with one server name per line (blank lines and lines starting with # are ignored).

.PARAMETER Customer
    Your organisation's name, recorded in each result.

.PARAMETER OutputFolder
    Where to save the results. Created if missing. Default: .\iis-patch-check-results

.PARAMETER ScriptPath
    Path to iis_patch_check.ps1. Default: next to this file.

.PARAMETER Credential
    Optional credentials for the remote servers (default: the current user).

.EXAMPLE
    .\Invoke-IisPatchCheckRemote.ps1 -ServerListFile .\servers.txt -Customer 'Example Ltd'

.NOTES
    CovertSwarm IIS Patch Check, version 2.1.0. https://www.covertswarm.com
#>
[CmdletBinding(DefaultParameterSetName = 'Names')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Names')][string[]]$ComputerName,
    [Parameter(Mandatory = $true, ParameterSetName = 'File')][string]$ServerListFile,
    [Parameter(Mandatory = $true)][string]$Customer,
    [string]$OutputFolder = '.\iis-patch-check-results',
    [string]$ScriptPath = (Join-Path $PSScriptRoot 'iis_patch_check.ps1'),
    [System.Management.Automation.PSCredential]$Credential
)

if ($PSCmdlet.ParameterSetName -eq 'File') {
    $ComputerName = @(Get-Content -LiteralPath $ServerListFile | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') })
}
$ComputerName = @($ComputerName | Select-Object -Unique)
if ($ComputerName.Count -eq 0) { Write-Error 'No server names given.'; exit 3 }
if (-not (Test-Path -LiteralPath $ScriptPath)) { Write-Error "iis_patch_check.ps1 not found at $ScriptPath"; exit 3 }

$code = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $ScriptPath).Path)
if (-not (Test-Path -LiteralPath $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder | Out-Null }
$outDir = (Resolve-Path -LiteralPath $OutputFolder).Path

$remote = {
    param([string]$Code, [string]$Customer)
    $dir = Join-Path $env:TEMP ('covertswarm-iispc-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $ps1 = Join-Path $dir 'iis_patch_check.ps1'
        $out = Join-Path $dir 'result.json'
        [System.IO.File]::WriteAllText($ps1, $Code, (New-Object System.Text.UTF8Encoding $true))
        # 64-bit Windows PowerShell, so the check sees the real registry and System32.
        $exe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ps1 -OutputFile $out -Customer $Customer -Quiet | Out-Null
        $rc = $LASTEXITCODE
        if (Test-Path -LiteralPath $out) {
            [pscustomobject]@{ Server = $env:COMPUTERNAME; ExitCode = $rc; Json = [System.IO.File]::ReadAllText($out) }
        } else {
            [pscustomobject]@{ Server = $env:COMPUTERNAME; ExitCode = $rc; Json = $null }
        }
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$icm = @{ ComputerName = $ComputerName; ScriptBlock = $remote; ArgumentList = @($code, $Customer)
          ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
if ($Credential) { $icm.Credential = $Credential }
$results = @(Invoke-Command @icm)

$status = @{ 0 = 'ALL_PATCHED_OR_NOT_APPLICABLE'; 1 = 'ACTION_REQUIRED'; 2 = 'RESTART_REQUIRED'; 3 = 'INCOMPLETE_EVIDENCE' }
$done = @{}
foreach ($r in $results) {
    $name = "$($r.PSComputerName)"
    $done[$name.ToLowerInvariant()] = $true
    if ($r.Json) {
        $file = Join-Path $outDir (($name -replace '[^A-Za-z0-9._-]', '_') + '.json')
        [System.IO.File]::WriteAllText($file, $r.Json, (New-Object System.Text.UTF8Encoding $false))
        $s = $status[[int]$r.ExitCode]; if (-not $s) { $s = "exit code $($r.ExitCode)" }
        Write-Host ("{0,-30} {1,-30} {2}" -f $name, $s, $file)
    } else {
        Write-Host ("{0,-30} {1}" -f $name, "FAILED: the check produced no result (exit code $($r.ExitCode))")
    }
}
$failed = @($ComputerName | Where-Object { -not $done.ContainsKey("$_".ToLowerInvariant()) })
if ($failed.Count -gt 0) {
    Write-Host ''
    Write-Host 'Could not run on these servers (check them by hand with iis_patch_check.ps1):'
    foreach ($f in $failed) {
        $err = @($remoteErrors | Where-Object { "$($_.TargetObject)" -eq $f -or "$($_.OriginInfo.PSComputerName)" -eq $f }) | Select-Object -First 1
        Write-Host ("   {0}: {1}" -f $f, $(if ($err) { $err.Exception.Message } else { 'no response' }))
    }
}
Write-Host ''
Write-Host "Results saved in $outDir. Please send the .json files to CovertSwarm through the agreed secure channel."
