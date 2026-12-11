# CovertSwarm IIS Patch Check: internal pack

Version 2.1.0. **Internal: for CovertSwarm consultants running host checks on client networks.** The client-facing pack is
`CovertSwarm-IIS-Patch-Check-<version>.zip`.

Checks Windows servers for the fixes for three Microsoft IIS vulnerabilities from December 2026:

| CVE | Fixed by | How it's checked |
|---|---|---|
| CVE-2026-105519 (IIS path-equivalence access bypass, exploited) | Out-of-band Windows update, 10 Dec 2026 | Running Windows build (`CurrentBuild.UBR`) against Microsoft's fixed build, including hotpatches |
| CVE-2026-142748 (NemesIIS) | .NET Framework update, 8 Dec 2026 | Every `System.Web.dll` file version, and the copy loaded by each running `w3wp.exe` |
| CVE-2026-145705 (IIS2Bleed) | Windows update, 8 Dec 2026 | Running Windows build against Microsoft's fixed build |

## Contents

| File | Purpose | Writes |
|---|---|---|
| `iis_patch_check.ps1` | The check. Runs on one server, read-only | Only the `-OutputFile` you name |
| `Invoke-IisPatchCheckRemote.ps1` | Runs the check on a list of servers over PowerShell remoting (WinRM) | A temporary copy of the script and its result on each server, deleted straight after; results locally |
| `Get-IisPatchCheckSummary.ps1` | One table (and optional CSV) across all result files, worst first | Only the `-CsvPath` you name |

All three run on Windows PowerShell 5.1 or PowerShell 7. No modules or internet access needed. The summary script also runs
on macOS and Linux with PowerShell 7.

## Before you start

- Written authorisation from the client that covers running scripts on the named servers, and the account to use.
- An account that is a local administrator on the servers. Without it, results can be `UNKNOWN`.
- For remote runs: WinRM reachable on the servers (TCP 5985/5986; enabled by default on Windows Server).
- Tell the client's SOC: PowerShell logging or EDR will see a script reading the registry, files, processes and IIS
  configuration.
- Unblock the scripts once after copying the pack to a Windows machine:

  ```powershell
  Unblock-File .\*.ps1
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force   # this window only
  ```

## One server (logged on locally)

Open **Windows PowerShell** with **Run as administrator** (not "(x86)"):

```powershell
.\iis_patch_check.ps1 -OutputFile "$env:COMPUTERNAME.json" -Customer 'Client Ltd' -AssetUrl 'https://portal.client.example/'
```

`-AssetUrl` is optional; add it if you'll combine results with an external scan in `iis_report.py`.

## Many servers (from one admin workstation)

Put the server names in `servers.txt`, one per line (`#` comments allowed), then:

```powershell
.\Invoke-IisPatchCheckRemote.ps1 -ServerListFile .\servers.txt -Customer 'Client Ltd' -OutputFolder .\results
# or: -ComputerName WEB01,WEB02   and/or   -Credential (Get-Credential)
```

Prints one line per server with its overall status, saves `results\<server>.json`, and lists servers it couldn't reach,
with the error. Check those individually. Common causes: WinRM blocked by a firewall, the account isn't an administrator on
the server, or a non-domain machine that needs `-Credential` and a TrustedHosts entry.

## Summary

```powershell
.\Get-IisPatchCheckSummary.ps1 -Path .\results -CsvPath .\summary.csv -Detail
```

```
Server   Overall              CVE_2026_105519      NemesIIS                IIS2Bleed        UpdatesNeeded
------   -------              ---------------      --------                ---------        -------------
WEB01    ACTION_REQUIRED      VULNERABLE_UNPATCHED PATCHED_VERIFIED        PATCHED_VERIFIED KB5143584
APP19    RESTART_REQUIRED     PATCHED_VERIFIED     PATCHED_PENDING_RESTART PATCHED_VERIFIED KB5137289 KB5137290
WEB02    ALL_PATCHED_OR_NOT_APPLICABLE ...
```

`-Detail` adds the reasons and the expected updates for each result that isn't patched. The CSV has one row per server:
server, FQDN, customer, OS and build, overall status, the three verdicts, updates needed, whether it ran elevated, when it
ran, script version and file name.

Results from script 2.0.0 show `NOT_CHECKED` for NemesIIS and IIS2Bleed (that version checked only CVE-2026-105519).
1.0.0 files are skipped.

## Results

| Verdict (per CVE) | Meaning |
|---|---|
| `PATCHED_VERIFIED` | Fix installed and active |
| `PATCHED_PENDING_RESTART` | Fix installed, not active until a restart (NemesIIS: until the IIS app pools are recycled) |
| `VULNERABLE_UNPATCHED` | Fix missing |
| `NOT_APPLICABLE_VERIFIED` | Component not present (IIS not installed; HTTP/2 not in HTTP.sys on pre-2016 builds) |
| `NO_VENDOR_FIX_AVAILABLE` | NemesIIS on Server 2012 / 2012 R2: affected, no Microsoft update |
| `UNKNOWN` | Not enough evidence (not elevated, 32-bit PowerShell, unlisted Windows version, contradictory servicing state). Never treat as safe |

| Overall | Exit code |
|---|---|
| `ALL_PATCHED_OR_NOT_APPLICABLE` | 0 |
| `ACTION_REQUIRED` (vulnerable or no vendor fix) | 1 |
| `RESTART_REQUIRED` | 2 |
| `INCOMPLETE_EVIDENCE` (any unknown) | 3 |

Each JSON file contains `overall`, one entry per CVE under `assessments` (`verdict`, `confidence`, `reasons`,
`expected_kbs`, `evidence`, `exposure`, `limitations`) and the raw `inventory` the verdicts were derived from. It holds no
`web.config` contents, keys, connection strings or identities; configuration conditions are yes/no only.

To re-evaluate a saved result (any OS with PowerShell 7): `.\iis_patch_check.ps1 -InventoryFile .\results\WEB01.json`.

## Handling

- Result files contain client server names, patch levels and IIS site names: store them with the engagement data, not in git.
- After a remote run nothing is left on the servers. After a local run, delete the script and JSON from the server.
- Exchange Online, SharePoint Online and other Microsoft-hosted services aren't the client's servers: don't run the check
  against them and don't report them.

## Limitations

- Live collection has not yet been tested on Windows (tests ran on synthetic inventories with PowerShell 7). Do a first
  run on a lab server you know the patch state of.
- `Invoke-IisPatchCheckRemote.ps1` has not been tested against a real domain.
- The scripts are unsigned. Clients that enforce `AllSigned`, AppLocker or WDAC need a signed copy or a hash rule.
- Microsoft's fix data is a snapshot (8–11 December 2026). Check for re-released or new KBs before relying on old results.
