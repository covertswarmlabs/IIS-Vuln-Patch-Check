# CovertSwarm IIS Patch Check

**Version 2.1.0 | PowerShell | Host-based security update verification**

A defensive assessment toolkit for Windows administrators to check patch and configuration evidence for three Microsoft IIS vulnerabilities disclosed in December 2026. Developed by CovertSwarm to complement external exposure assessments. Identifying IIS externally does not establish whether a server is patched.

> Validation status: the supplied release documentation records synthetic-inventory testing only. Live Windows collection and domain-based remote execution have not yet been validated. Test on a known-state lab server before production use.

## Coverage

| Vulnerability | Assessment method |
|---|---|
| [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | Running Windows build against applicable fixed build, including supported hotpatch mappings |
| [CVE-2026-142748 (NemesIIS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | System.Web.dll versions on disk and loaded by IIS worker processes |
| [CVE-2026-145705 (IIS2Bleed)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | Running Windows build and relevant configuration evidence |

The checks distinguish installed fixes from evidence that a fix is active. They do not exploit vulnerabilities or establish whether compromise has occurred.

## Files

| File | Purpose |
|---|---|
| `iis_patch_check.ps1` | Local, read-only assessment with JSON output |
| `Invoke-IisPatchCheckRemote.ps1` | Optional client-pack helper for checking named servers using existing PowerShell remoting |

## Requirements

- Windows Server 2016, 2019, 2022 or 2025; Windows 10/11 mappings are also included. Unsupported or unmapped systems may produce incomplete results.
- 64-bit Windows PowerShell 5.1 or PowerShell 7.
- An approved local administrator account for complete collection.
- For remote assessment, existing authorised WinRM connectivity and appropriate credentials.
- Follow your organisation's change management, script-signing and endpoint security policies. The scripts are unsigned in this release. Obtain approval or a signed release where required; do not disable security controls.

## Usage

Download the approved release package and verify its integrity before execution. Run only on systems you own or are authorised to assess. Notify your security operations team where appropriate.

### Local assessment

From an approved elevated 64-bit PowerShell session, in the directory containing the script:

```powershell
.\iis_patch_check.ps1 -OutputFile "$env:COMPUTERNAME.json" -Customer 'Example Organisation'
```

Optional: use `-AssetUrl` to associate a known application URL with the host result. Assess every relevant node, including servers behind load balancers.

### Remote assessment

The optional helper allows administrators to run the same check centrally against named servers over existing PowerShell remoting. Place the approved server names in `servers.txt`, one per line, and run from an authorised administrative workstation:

```powershell
.\Invoke-IisPatchCheckRemote.ps1 -ServerListFile .\servers.txt -Customer 'Example Organisation' -OutputFolder .\results
```

The helper saves per-server JSON locally and reports connection failures. A failed connection is not a clean result; arrange an individual check. The helper temporarily copies files to remote servers and is designed to remove them afterwards. The local assessment itself does not initiate external network connections.

## Understanding results

| Per-CVE verdict | Interpretation |
|---|---|
| `PATCHED_VERIFIED` | Evidence indicates fix installed and active |
| `PATCHED_PENDING_RESTART` | Fix present but restart or application-pool recycling is required |
| `VULNERABLE_UNPATCHED` | Required fix missing |
| `NOT_APPLICABLE_VERIFIED` | Evidence indicates affected component is absent or not applicable |
| `NO_VENDOR_FIX_AVAILABLE` | Affected platform without a mapped vendor fix; review vendor guidance |
| `UNKNOWN` | Insufficient or conflicting evidence; do not treat as safe |

| Overall status | Exit code |
|---|---:|
| `ALL_PATCHED_OR_NOT_APPLICABLE` | 0 |
| `ACTION_REQUIRED` | 1 |
| `RESTART_REQUIRED` | 2 |
| `INCOMPLETE_EVIDENCE` | 3 |

Review individual CVE verdicts and limitations, not only the overall status. Apply relevant vendor guidance and retest after approved remediation.

## Data handling and safety

The local script is designed to read registry, update, file, process and IIS configuration evidence without installing updates, changing settings, restarting services or collecting configuration file contents or secrets. It writes the named JSON output. Remote execution additionally uses WinRM and temporary files. PowerShell logging and endpoint detection tooling may record these activities.

JSON results include server names, builds, patch levels, IIS site and application names, evidence and collection warnings. Treat results as confidential. Do not upload customer results to GitHub issues or public repositories. Share through an agreed secure channel.

## Integrity verification

```powershell
Get-FileHash .\iis_patch_check.ps1 -Algorithm SHA256
Get-FileHash .\Invoke-IisPatchCheckRemote.ps1 -Algorithm SHA256
```

SHA-256 hashes of the supplied v2.1.0 archive files:

| File | SHA-256 |
|---|---|
| `iis_patch_check.ps1` | `7ff103fa2108547926da1312ab6900b9a3ab503e3847154955608e54fb1d4a17` |
| `Invoke-IisPatchCheckRemote.ps1` | `803dd9ed98b35375aae77288faa5da0d242d8e881b6b75736da600c3e08e75f6` |

Regenerate these hashes when scripts change or are signed.

## Limitations

- Embedded Microsoft fix mappings are a snapshot from 8–11 December 2026; check current vendor guidance before relying on results.
- Synthetic test coverage is not a substitute for live Windows or domain testing.
- Missing privileges, unsupported platforms and incomplete evidence can prevent reliable classification.
- This is a patch and configuration assessment, not a compromise investigation or guarantee of exploitability.
- Do not run against Microsoft-hosted services or other systems outside your administrative authority.

## Support and licensing

Contact your CovertSwarm engagement lead for assistance. Report issues privately with sanitised diagnostic information. Distribution and licensing terms must be confirmed by CovertSwarm before public release.
