# Bulk-delete Microsoft Defender for Endpoint file indicators

PowerShell script to delete file indicators of compromise (IOCs) using a CSV of
MD5, SHA-1, or SHA-256 hashes.

The script resolves hashes to active indicator IDs and calls the Defender for
Endpoint Batch Delete Indicators API in batches of up to 500 IDs.

## Requirements

- PowerShell 7 or later; no additional modules.
- A commercial-cloud Microsoft Defender for Endpoint tenant.
- An Entra application with the **WindowsDefenderATP application permission
  `Ti.ReadWrite.All`**, with administrator consent.
- The tenant ID, application (client) ID, and client secret **value**.

## Usage

1. Make a local copy for your credentials:

   ```powershell
   Copy-Item .\Remove-MdeFileIndicators.ps1 .\Remove-MdeFileIndicators.local.ps1
   ```

2. Edit the configuration section in that local copy:

   ```powershell
   $TenantId = 'YOUR-TENANT-ID'
   $AppId = 'YOUR-APP-ID'
   $AppSecret = 'YOUR-APP-SECRET'
   ```

   The secret is stored as plain text. Restrict access to the configured file.
   Never commit, upload, or share it. The `.local.ps1` copy is excluded by
   `.gitignore`; editing credentials into the tracked original is not protected.

3. Create `hashes.csv` with a `Hash` header and one file hash per row. See
   `hashes.example.csv` for synthetic examples; replace them with your hashes.

4. Preview and review the generated results CSV:

   ```powershell
   .\Remove-MdeFileIndicators.local.ps1 -CsvPath .\hashes.csv -WhatIf
   ```

5. Delete after confirmation:

   ```powershell
   .\Remove-MdeFileIndicators.local.ps1 -CsvPath .\hashes.csv
   ```

Use `-HashColumn Digest` for a different header, `-Delimiter ';'` for a
semicolon-separated input, and `-ReportPath` for an explicit output filename.
The output filename must not already exist. Preview also authenticates, reads
indicators, and writes a report, but never sends a deletion request.

## Scope and safety

- Selects every matching active, visible **file** indicator, regardless of action
  or device group. Certificate thumbprints, URLs, domains, and IPs are excluded.
- Rejects empty/invalid hashes before authentication; collapses duplicate hashes.
- Reports unmatched hashes as `NotFound`. Expired or inaccessible indicators are
  not returned by the listing API.
- Paces API requests and honors `Retry-After` when throttled.
- Does not blindly retry ambiguous deletion failures such as timeouts or HTTP 5xx.
  Inspect service state and the `OutcomeUnknown` report entries before retrying.
- Records successful earlier batches if a later batch fails. `Deleted` means
  HTTP 204 was received, not independent verification.

**Deletion changes protection policy and cannot be undone by this script.**

## Offline regression checks

```powershell
.\Test-Remove-MdeFileIndicators.ps1
```

These checks use mocked HTTP calls and do not authenticate or contact Defender.

## API documentation

- [Batch Delete Indicators](https://learn.microsoft.com/en-us/defender-endpoint/api/batch-delete-ti-indicators)
- [List Indicators](https://learn.microsoft.com/en-us/defender-endpoint/api/get-ti-indicators-collection)
- [App-only authentication](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp)
