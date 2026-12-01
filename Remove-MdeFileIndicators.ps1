#requires -Version 7.0
<#
.SYNOPSIS
Deletes Microsoft Defender for Endpoint file indicators matching hashes in a CSV.
.DESCRIPTION
Requires an Entra application with the WindowsDefenderATP application permission
Ti.ReadWrite.All and tenant administrator consent. Uses client credentials against
the commercial Microsoft cloud. No PowerShell modules are required.

Set $TenantId, $AppId, and $AppSecret in the configuration section below param().
Use the client secret VALUE, not its secret ID. The secret is stored as plain text:
restrict access to this file and never commit or share a configured copy.

The CSV must have a Hash column (or specify -HashColumn). MD5, SHA-1, and SHA-256
are inferred from 32, 40, and 64 hexadecimal characters. Blank or invalid values
abort the entire run before authentication. Duplicate hashes are collapsed.

Lists active file indicators before deleting anything. Every indicator with a
matching hash AND file-hash type is selected, regardless of action or device group.
Certificate thumbprints, URLs, domains, and IP addresses are never selected.
Expired/invisible indicators are not returned by the List Indicators API.

-WhatIf authenticates and reads indicators, but never sends a deletion request.
Both preview and execution write a results CSV. Its name must not already exist.
Deleted means the service returned HTTP 204; it is not an independent verification.
Deletion changes protection policy and cannot be undone by this script.

API requests are paced at least 2.5 seconds apart (below both documented limits).
GET requests retry 429 and transient server errors. Deletions retry ONLY HTTP 429.
Other deletion failures, including timeouts and 5xx, stop the run; their outcome
may be unknown. Inspect the results and service state before running again.
Earlier successful batches are not rolled back.
.PARAMETER CsvPath
Path to a headered CSV containing one file hash per row.
.PARAMETER HashColumn
CSV column containing hashes. Defaults to Hash. Other columns are ignored.
.PARAMETER Delimiter
CSV delimiter. Defaults to comma; use ';' for semicolon-separated files.
.PARAMETER ReportPath
Output CSV, defaulting to a unique timestamped name in the current directory.
.EXAMPLE
# First fill in the configuration section in this script.
.\Remove-MdeFileIndicators.ps1 -CsvPath '.\hashes.csv' -WhatIf
.\Remove-MdeFileIndicators.ps1 -CsvPath '.\hashes.csv'
.LINK
https://learn.microsoft.com/en-us/defender-endpoint/api/batch-delete-ti-indicators
.LINK
https://learn.microsoft.com/en-us/defender-endpoint/api/get-ti-indicators-collection
.LINK
https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $CsvPath,

    [ValidateNotNullOrEmpty()]
    [string] $HashColumn = 'Hash',

    [char] $Delimiter = ',',

    [ValidateNotNullOrEmpty()]
    [string] $ReportPath = (Join-Path $PWD ("MdeIndicatorDeletion-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))),

    [ValidateRange(1, 500)]
    [int] $BatchSize = 500
)

# Configuration: edit these values locally. Never commit or share the configured file.
$TenantId = 'YOUR-TENANT-ID'  # Replace with your tenant ID
$AppId = 'YOUR-APP-ID'       # Replace with your app ID
$AppSecret = 'YOUR-APP-SECRET'   # Replace with your app secret

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$apiRoot = 'https://api.security.microsoft.com/api'
$state = @{
    Token = $null
    TokenExpiry = [datetime]::MinValue
    LastRequest = [datetime]::MinValue
}

function Get-AppToken {
    if ($state.Token -and [datetime]::UtcNow -lt $state.TokenExpiry) {
        return $state.Token
    }

    $body = @{
        client_id = $AppId
        client_secret = $AppSecret
        grant_type = 'client_credentials'
        scope = 'https://api.securitycenter.microsoft.com/.default'
    }
    try {
        $response = Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -ContentType 'application/x-www-form-urlencoded' -Body $body `
            -TimeoutSec 120 -MaximumRedirection 0 -ErrorAction Stop
    }
    finally {
        $body.client_secret = $null
    }
    if ([string]::IsNullOrWhiteSpace($response.access_token) -or [int] $response.expires_in -le 120) {
        throw 'Authentication did not return a usable access token and lifetime.'
    }
    $state.Token = $response.access_token
    $state.TokenExpiry = [datetime]::UtcNow.AddSeconds([int] $response.expires_in - 120)
    return $state.Token
}

function Invoke-MdeRequest {
    param(
        [Parameter(Mandatory)] [ValidateSet('Get', 'Post')] [string] $Method,
        [Parameter(Mandatory)] [string] $Uri,
        [string] $Body
    )

    for ($attempt = 0; $attempt -le 5; $attempt++) {
        $token = Get-AppToken
        $wait = 2500 - ([datetime]::UtcNow - $state.LastRequest).TotalMilliseconds
        if ($wait -gt 0) {
            Start-Sleep -Milliseconds ([int][math]::Ceiling($wait))
        }
        $parameters = @{
            Method = $Method
            Uri = $Uri
            Headers = @{ Authorization = "Bearer $token" }
            TimeoutSec = 120
            MaximumRedirection = 0
            ErrorAction = 'Stop'
            StatusCodeVariable = 'statusCode'
        }
        if ($Method -eq 'Post') {
            $parameters.Body = $Body
            $parameters.ContentType = 'application/json'
        }
        $state.LastRequest = [datetime]::UtcNow
        try {
            $result = Invoke-RestMethod @parameters
            if ($Method -eq 'Post' -and $statusCode -ne 204) {
                throw "Unexpected deletion response HTTP $statusCode; verify the service state."
            }
            return $result
        }
        catch {
            $httpResponse = $null
            if ($_.Exception.PSObject.Properties['Response']) {
                $httpResponse = $_.Exception.Response
            }
            $status = if ($httpResponse) { [int] $httpResponse.StatusCode } else { 0 }
            $canRetry = $status -eq 429 -or (
                $Method -eq 'Get' -and $status -in @(500, 502, 503, 504)
            )
            if (-not $canRetry -or $attempt -eq 5) {
                throw
            }

            $seconds = [math]::Pow(2, $attempt + 1)
            if ($httpResponse.Headers.RetryAfter) {
                $retryAfter = $httpResponse.Headers.RetryAfter
                if ($null -ne $retryAfter.Delta) {
                    $seconds = [math]::Max($seconds, $retryAfter.Delta.TotalSeconds)
                }
                elseif ($null -ne $retryAfter.Date) {
                    $seconds = [math]::Max($seconds, ($retryAfter.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds)
                }
            }
            Write-Warning "HTTP $status from Defender. Retrying in $([math]::Ceiling($seconds)) seconds ($($attempt + 1)/5)."
            Start-Sleep -Seconds ([int][math]::Ceiling($seconds))
        }
    }
}

$rows = @(Import-Csv -LiteralPath $CsvPath -Delimiter $Delimiter)
if ($rows.Count -eq 0) {
    throw 'The CSV has no data rows.'
}
if ($HashColumn -notin $rows[0].PSObject.Properties.Name) {
    throw "CSV column '$HashColumn' was not found. Use -HashColumn to specify its name."
}

$hashTypes = @{}
$invalidRows = [System.Collections.Generic.List[int]]::new()
for ($index = 0; $index -lt $rows.Count; $index++) {
    $hash = ([string] $rows[$index].$HashColumn).Trim().ToLowerInvariant()
    if ($hash -notmatch '^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$') {
        $invalidRows.Add($index + 1)
        continue
    }
    $hashTypes[$hash] = switch ($hash.Length) {
        32 { 'FileMd5' }
        40 { 'FileSha1' }
        64 { 'FileSha256' }
    }
}
if ($invalidRows.Count -gt 0) {
    throw "Invalid or empty hashes at CSV data row(s): $($invalidRows -join ', '). No API calls were made."
}
if (Test-Path -LiteralPath $ReportPath) {
    throw "Report already exists: $ReportPath. Choose a new -ReportPath."
}
$parsedId = [guid]::Empty
if (-not [guid]::TryParse($TenantId, [ref] $parsedId) -or $parsedId -eq [guid]::Empty) {
    throw 'Set a valid $TenantId GUID in the configuration section of this script.'
}
if (-not [guid]::TryParse($AppId, [ref] $parsedId) -or $parsedId -eq [guid]::Empty) {
    throw 'Set a valid $AppId GUID in the configuration section of this script.'
}
if ([string]::IsNullOrWhiteSpace($AppSecret) -or $AppSecret -eq 'YOUR-APP-SECRET') {
    throw 'Set $AppSecret to the client secret VALUE in the configuration section of this script.'
}
Write-Host "Loaded $($hashTypes.Count) unique hashes from $($rows.Count) CSV rows."

$matches = [System.Collections.Generic.List[object]]::new()
$seenIds = [System.Collections.Generic.HashSet[string]]::new()
$matchedHashes = [System.Collections.Generic.HashSet[string]]::new()
$pageSize = 10000
$skip = 0
$filter = [uri]::EscapeDataString("indicatorType eq 'FileMd5' or indicatorType eq 'FileSha1' or indicatorType eq 'FileSha256'")
do {
    $uri = "$apiRoot/indicators?`$filter=$filter&`$top=$pageSize&`$skip=$skip"
    $page = Invoke-MdeRequest -Method Get -Uri $uri
    if ($null -eq $page -or -not $page.PSObject.Properties['value'] -or $null -eq $page.value) {
        throw 'Defender returned an invalid indicator collection. Nothing has been deleted.'
    }
    $indicators = @($page.value)
    foreach ($indicator in $indicators) {
        $hash = ([string] $indicator.indicatorValue).Trim().ToLowerInvariant()
        if (-not $hashTypes.ContainsKey($hash) -or $indicator.indicatorType -ne $hashTypes[$hash]) {
            continue
        }
        $id = [string] $indicator.id
        if ([string]::IsNullOrWhiteSpace($id)) {
            throw 'A matching indicator has no ID. Nothing has been deleted.'
        }
        if ($seenIds.Add($id)) {
            [void] $matchedHashes.Add($hash)
            $matches.Add([pscustomobject]@{
                Hash = $hash
                IndicatorType = [string] $indicator.indicatorType
                IndicatorId = $id
                Status = 'Pending'
                Detail = ''
            })
        }
    }
    $skip += $indicators.Count
} while ($indicators.Count -eq $pageSize)

$report = [System.Collections.Generic.List[object]]::new()
$report.AddRange($matches)
foreach ($hash in ($hashTypes.Keys | Sort-Object)) {
    if (-not $matchedHashes.Contains($hash)) {
        $report.Add([pscustomobject]@{
            Hash = $hash
            IndicatorType = $hashTypes[$hash]
            IndicatorId = ''
            Status = 'NotFound'
            Detail = 'No matching active, visible file indicator was returned by the API.'
        })
    }
}
$report | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8 -NoClobber -WhatIf:$false -Confirm:$false
Write-Host "Matched $($matches.Count) indicators for $($matchedHashes.Count) hashes. Results: $ReportPath"
if ($matchedHashes.Count -lt $hashTypes.Count) {
    Write-Warning "$($hashTypes.Count - $matchedHashes.Count) hashes were not found among active, visible file indicators."
}
if ($matches.Count -eq 0) {
    return
}

if (-not $PSCmdlet.ShouldProcess(
    "tenant $TenantId - $($matches.Count) file indicator(s) matching $($matchedHashes.Count) CSV hash(es), across all actions/device groups",
    'Permanently delete Defender for Endpoint indicators'
)) {
    foreach ($item in $matches) {
        $item.Status = if ($WhatIfPreference) { 'WouldDelete' } else { 'Skipped' }
    }
    $report | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8 -WhatIf:$false -Confirm:$false
    return
}

for ($offset = 0; $offset -lt $matches.Count; $offset += $BatchSize) {
    $end = [math]::Min($offset + $BatchSize, $matches.Count) - 1
    $batch = @($matches[$offset..$end])
    $body = @{ IndicatorIds = [string[]] @($batch | ForEach-Object { $_.IndicatorId }) } | ConvertTo-Json -Compress
    foreach ($item in $batch) {
        $item.Status = 'OutcomeUnknown'
        $item.Detail = 'Batch prepared for submission; no successful response recorded. Verify service state before retrying.'
    }
    # Persist uncertainty before sending so interruption cannot leave a success-shaped report.
    $report | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8 -WhatIf:$false -Confirm:$false
    try {
        $null = Invoke-MdeRequest -Method Post -Uri "$apiRoot/indicators/BatchDelete" -Body $body
    }
    catch {
        foreach ($item in $batch) {
            $item.Detail = "Deletion was not confirmed. Inspect service state before retrying. $($_.Exception.Message)"
        }
        $report | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8 -WhatIf:$false -Confirm:$false
        throw
    }
    foreach ($item in $batch) {
        $item.Status = 'Deleted'
        $item.Detail = 'BatchDelete returned HTTP 204.'
    }
    $report | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8 -WhatIf:$false -Confirm:$false
    Write-Host "Deleted $($end + 1) of $($matches.Count) indicators."
}
