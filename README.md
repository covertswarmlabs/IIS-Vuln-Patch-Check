# CovertSwarm IIS Vulnerability Patch Check

## Overview

Developed by CovertSwarm, the IIS Vulnerability Patch Check toolkit helps organisations assess their exposure to three Microsoft IIS vulnerabilities disclosed in December 2026 and verify whether the relevant security updates have been installed and are active.

Initially developed to support CovertSwarm customers as part of our vulnerability response activities, we have made this toolkit freely available to the wider cybersecurity community.

The toolkit provides a non-exploitative approach to patch and configuration verification, helping security teams and system administrators identify missing updates, outstanding restart requirements and potentially affected infrastructure.

Assessments can be performed directly on individual Windows servers or centrally across multiple servers using PowerShell remoting.

The toolkit does not exploit vulnerabilities, install updates, restart services or modify system configurations.

## Vulnerability coverage

| CVE | Remediation | Verification method |
|---|---|---|
| CVE-2026-105519 (IIS path-equivalence access bypass) | Out-of-band Windows update, 10 December 2026 | Compares the running Windows build (`CurrentBuild.UBR`) against Microsoft's fixed build, including hotpatches |
| CVE-2026-142748 (NemesIIS) | .NET Framework update, 8 December 2026 | Checks `System.Web.dll` file versions and the versions loaded by running `w3wp.exe` processes |
| CVE-2026-145705 (IIS2Bleed) | Windows update, 8 December 2026 | Compares the running Windows build against Microsoft's fixed build |

## Toolkit contents

| File | Purpose | Files written |
|---|---|---|
| `iis_patch_check.ps1` | Performs a read-only assessment on an individual server | Specified JSON output file |
| `Invoke-IisPatchCheckRemote.ps1` | Performs assessments across multiple servers using PowerShell remoting (WinRM) | Temporary assessment files on remote servers, with automatic cleanup and results saved locally |
| `Get-IisPatchCheckSummary.ps1` | Consolidates assessment results into a summary table and optional CSV report | Optional CSV output file |

All three scripts support Windows PowerShell 5.1 and PowerShell 7. No additional PowerShell modules or internet access are required.

The summary script can also be executed on macOS and Linux using PowerShell 7.

## Prerequisites

Before running the toolkit, ensure that:

- You have permission to assess the relevant infrastructure.
- You are using an account with local administrator privileges on the servers being assessed. Insufficient privileges may result in an `UNKNOWN` verdict.
- You are using a 64-bit PowerShell environment.
- For remote assessments, PowerShell remoting (WinRM) is configured and accessible from your administrative workstation (TCP 5985 or 5986).
- Your security operations team is aware of the assessment where appropriate. PowerShell logging and endpoint security tooling may record activities involving registry queries, file inspection, process enumeration and IIS configuration checks.
- Execution of the scripts complies with your organisation's security and change management policies.

The scripts are currently unsigned. Organisations enforcing signed-script requirements or application control policies should review and approve the toolkit through their established security procedures before execution.

## Assessing an individual server

The assessment script can be executed directly on a Windows server without requiring external network connectivity.

Open a 64-bit PowerShell session using **Run as administrator**, navigate to the toolkit directory and execute:

```powershell
.\iis_patch_check.ps1 -OutputFile "$env:COMPUTERNAME.json" -Customer 'Example Organisation' -AssetUrl 'https://portal.example.com/'
```

The assessment results will be saved to the specified JSON file.

The `-AssetUrl` parameter is optional and allows you to associate the assessment results with a relevant application or externally accessible asset.

## Assessing multiple servers remotely

For organisations with multiple IIS servers, the toolkit supports centralised assessment using PowerShell remoting. This removes the need to manually log on to each server individually.

Create a file named `servers.txt` containing the hostnames of the servers you wish to assess, one per line.

Lines beginning with `#` are treated as comments.

From an authorised administrative workstation, execute:

```powershell
.\Invoke-IisPatchCheckRemote.ps1 -ServerListFile .\servers.txt -Customer 'Example Organisation' -OutputFolder .\results
```

Alternatively, individual server names can be supplied using the `-ComputerName` parameter:

```powershell
.\Invoke-IisPatchCheckRemote.ps1 -ComputerName WEB01,WEB02 -Customer 'Example Organisation' -OutputFolder .\results
```

Where an alternative authorised account is required, credentials can be supplied using the `-Credential` parameter.

The remote assessment script:

- Displays the overall assessment status for each server.
- Saves individual JSON reports to the specified results directory.
- Identifies servers that could not be reached or assessed.
- Is designed to automatically remove temporary assessment files from remote servers following execution.

Servers that cannot be assessed remotely should be reviewed individually.

Common causes of remote assessment failures include firewall restrictions, unavailable WinRM services, insufficient permissions or authentication configuration issues. Any changes to remote access configurations should follow your organisation's established security policies.

## Generating a consolidated report

The summary script allows organisations to combine individual assessment results into a single report, helping infrastructure and security teams prioritise remediation.

```powershell
.\Get-IisPatchCheckSummary.ps1 -Path .\results -CsvPath .\summary.csv -Detail
```

Example output:

```text
Server   Overall              CVE_2026_105519      NemesIIS                IIS2Bleed        UpdatesNeeded
------   -------              ---------------      --------                --------        -------------
WEB01    ACTION_REQUIRED      VULNERABLE_UNPATCHED PATCHED_VERIFIED        PATCHED_VERIFIED KB5143584
APP19    RESTART_REQUIRED     PATCHED_VERIFIED     PATCHED_PENDING_RESTART PATCHED_VERIFIED KB5137289 KB5137290
WEB02    ALL_PATCHED_OR_NOT_APPLICABLE ...
```

The optional `-Detail` parameter provides additional information about assessment verdicts and expected security updates where remediation remains outstanding.

The CSV report contains one row per assessed server, including:

- Server name and fully qualified domain name (FQDN).
- Organisation name.
- Operating system and Windows build.
- Overall assessment status.
- Individual vulnerability verdicts.
- Required security updates.
- Whether the assessment was executed with elevated privileges.
- Assessment timestamp.
- Toolkit version.
- Associated result filename.

Results are ordered to help prioritise systems requiring attention.

## Understanding your results

Each vulnerability receives an individual assessment verdict.

| Verdict | Meaning |
|---|---|
| `PATCHED_VERIFIED` | Available evidence indicates that the relevant fix is installed and active |
| `PATCHED_PENDING_RESTART` | The fix is installed, but a restart or application pool recycle is required before it becomes active |
| `VULNERABLE_UNPATCHED` | The relevant security fix is missing |
| `NOT_APPLICABLE_VERIFIED` | The required affected component is not present, based on available evidence |
| `NO_VENDOR_FIX_AVAILABLE` | The affected platform does not have a corresponding fix in the toolkit's Microsoft update reference data |
| `UNKNOWN` | Insufficient or contradictory evidence prevents a reliable assessment |

An `UNKNOWN` result should not be interpreted as confirmation that a system is unaffected or secure. Further investigation may be required.

For NemesIIS, restarting or recycling the relevant IIS application pools may be necessary to ensure that running processes are using the updated .NET Framework components.

## Overall assessment status and exit codes

The toolkit produces an overall assessment status for each server.

| Overall status | Exit code | Description |
|---|---:|---|
| `ALL_PATCHED_OR_NOT_APPLICABLE` | 0 | All assessed vulnerabilities are reported as patched or not applicable |
| `ACTION_REQUIRED` | 1 | One or more fixes are missing or unavailable |
| `RESTART_REQUIRED` | 2 | A restart or application pool recycle is required |
| `INCOMPLETE_EVIDENCE` | 3 | One or more assessments could not be conclusively completed |

These exit codes can also support integration with existing reporting and automation workflows.

## JSON assessment results

Each JSON report contains an overall assessment status and an individual assessment for each vulnerability, including:

- `verdict`
- `confidence`
- `reasons`
- `expected_kbs`
- `evidence`
- `exposure`
- `limitations`

The report also contains the system inventory used to derive the assessment results.

The toolkit is designed not to collect `web.config` contents, cryptographic keys, connection strings or identities. Relevant configuration conditions are represented as yes/no indicators.

Previously collected inventory can be reassessed without reconnecting to the original server:

```powershell
.\iis_patch_check.ps1 -InventoryFile .\results\WEB01.json
```

This functionality is available on supported platforms running PowerShell 7.

## Security and data handling

Although the toolkit does not intentionally collect credentials or sensitive configuration contents, assessment reports may contain information about your infrastructure, including server names, IIS site names, operating system versions and patch levels.

We recommend:

- Storing assessment results securely in accordance with your organisation's information security policies.
- Restricting access to authorised personnel.
- Avoiding uploading assessment results to public GitHub repositories or other publicly accessible locations.
- Removing temporary assessment files from servers once they are no longer required.
- Using an approved secure file transfer mechanism when sharing assessment results with CovertSwarm or another trusted security provider.

Only assess infrastructure that your organisation owns, manages or is explicitly authorised to assess.

Microsoft-hosted services, including Exchange Online and SharePoint Online, should not be assessed using this toolkit.

## Known limitations

- Live Windows inventory collection has not yet been validated against a representative production environment. Current testing has been performed using synthetic inventories with PowerShell 7. We recommend initially executing the toolkit against a known lab or test server.
- Remote assessment functionality has not yet been tested against a live Windows domain.
- The scripts are currently unsigned. Organisations enforcing `AllSigned`, AppLocker or Windows Defender Application Control (WDAC) may require additional security approval before execution.
- Microsoft's security update reference data reflects information available between 8 and 11 December 2026. Always consult Microsoft's latest security guidance for subsequent updates, revised recommendations or superseded patches.
- The toolkit assesses patch and configuration evidence. It does not attempt exploitation or establish whether a system has previously been compromised.
- Assessment results should be considered alongside other security controls, vulnerability management activities and vendor guidance.

The toolkit is intended to complement, rather than replace, established vulnerability management and remediation processes.

## Microsoft security advisories

For the latest official information, affected products and remediation guidance, refer to Microsoft's Security Update Guide:

- [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
- [CVE-2026-142748 – NemesIIS](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [CVE-2026-145705 – IIS2Bleed](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)

