#requires -Version 7.0
# Offline regression checks. All HTTP calls and delays are replaced by test doubles.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sourceScript = Join-Path $PSScriptRoot 'Remove-MdeFileIndicators.ps1'
$work = Join-Path $PSScriptRoot ('.mde-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$scriptUnderTest = Join-Path $work 'Remove-MdeFileIndicators.ps1'
$global:MdeOfflineScenario = $null
$script:passed = 0

function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Start-Sleep {
    param($Milliseconds, $Seconds)
}

function Invoke-RestMethod {
    param($Method, $Uri, $ContentType, $Body, $TimeoutSec, $MaximumRedirection,
        $ErrorAction, $Headers, $StatusCodeVariable)

    $global:MdeOfflineScenario.Calls.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $Body })
    if ($Uri -like 'https://login.microsoftonline.com/*/oauth2/v2.0/token') {
        Assert-True ($Body.scope -eq 'https://api.securitycenter.microsoft.com/.default') 'Legacy MDE token audience'
        Assert-True ($Uri -eq 'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token') 'Configured tenant used'
        Assert-True ($Body.client_id -eq '22222222-2222-2222-2222-222222222222') 'Configured app ID used'
        Assert-True ($Body.client_secret -eq 'offline-placeholder') 'Configured app secret used'
        return [pscustomobject]@{ access_token = 'offline-test-token'; expires_in = 3600 }
    }
    Assert-True ($Headers.Authorization -eq 'Bearer offline-test-token') 'Authorization header'
    if ($Method -eq 'Get' -and $Uri -like 'https://api.security.microsoft.com/api/indicators?*') {
        $global:MdeOfflineScenario.GetCalls++
        if ($global:MdeOfflineScenario.GetFailures -gt 0) {
            $global:MdeOfflineScenario.GetFailures--
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::ServiceUnavailable)
            throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Simulated read failure', $response)
        }
        Assert-True ($Uri -match '\$skip=(\d+)') 'Explicit pagination offset'
        $skip = [int] $Matches[1]
        $values = @($global:MdeOfflineScenario.Indicators | Select-Object -Skip $skip -First 10000)
        Set-Variable -Name $StatusCodeVariable -Value 200 -Scope 1 -WhatIf:$false -Confirm:$false
        return [pscustomobject]@{ value = $values }
    }
    if ($Method -eq 'Post' -and $Uri -eq 'https://api.security.microsoft.com/api/indicators/BatchDelete') {
        $payload = $Body | ConvertFrom-Json
        Assert-True ($payload.IndicatorIds -is [array]) 'IndicatorIds is always a JSON array'
        Assert-True ($payload.IndicatorIds.Count -ge 1 -and $payload.IndicatorIds.Count -le 500) 'API batch limit'
        $global:MdeOfflineScenario.Posts.Add($payload)
        if ($global:MdeOfflineScenario.FailAtPost -eq $global:MdeOfflineScenario.Posts.Count) {
            if ($global:MdeOfflineScenario.PostStatus -eq 0) {
                throw [System.TimeoutException]::new('Simulated timeout')
            }
            $response = [System.Net.Http.HttpResponseMessage]::new(
                [System.Net.HttpStatusCode] $global:MdeOfflineScenario.PostStatus
            )
            $response.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::FromSeconds(5))
            throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Simulated delete failure', $response)
        }
        Set-Variable -Name $StatusCodeVariable -Value $global:MdeOfflineScenario.SuccessStatus -Scope 1 -WhatIf:$false -Confirm:$false
        return
    }
    throw "Unexpected HTTP request in offline test: $Method $Uri"
}

function New-Scenario {
    $global:MdeOfflineScenario = @{
        Calls = [System.Collections.Generic.List[object]]::new()
        Posts = [System.Collections.Generic.List[object]]::new()
        Indicators = @()
        GetCalls = 0
        GetFailures = 0
        FailAtPost = -1
        PostStatus = 0
        SuccessStatus = 204
    }
}

function New-Indicator {
    param([string] $Id, [string] $Hash, [string] $Type = 'FileMd5')
    [pscustomobject]@{ id = $Id; indicatorValue = $Hash; indicatorType = $Type }
}

function New-Input {
    param([string] $Name, [string[]] $Hashes)
    $path = Join-Path $work "$Name-input.csv"
    $Hashes | ForEach-Object { [pscustomobject]@{ Hash = $_ } } |
        Export-Csv -LiteralPath $path -NoTypeInformation
    return @{
        CsvPath = $path
        ReportPath = (Join-Path $work "$Name-results.csv")
    }
}

function Assert-Fails {
    param([scriptblock] $Action, [string] $Pattern)
    $caught = $null
    try { & $Action } catch { $caught = $_ }
    Assert-True ($null -ne $caught) 'Expected a terminating error'
    Assert-True ($caught.Exception.Message -match $Pattern) "Error matches '$Pattern': $($caught.Exception.Message)"
}

try {
    $sourceText = Get-Content -LiteralPath $sourceScript -Raw
    $configuredText = $sourceText.Replace(
        "`$TenantId = 'YOUR-TENANT-ID'",
        "`$TenantId = '11111111-1111-1111-1111-111111111111'"
    ).Replace(
        "`$AppId = 'YOUR-APP-ID'",
        "`$AppId = '22222222-2222-2222-2222-222222222222'"
    ).Replace(
        "`$AppSecret = 'YOUR-APP-SECRET'",
        "`$AppSecret = 'offline-placeholder'"
    )
    $configuredText | Set-Content -LiteralPath $scriptUnderTest
    $md5 = 'a' * 32
    $sha1 = 'b' * 40
    $sha256 = 'c' * 64
    $missing = 'd' * 32

    foreach ($setting in @('TenantId', 'AppId', 'AppSecret')) {
        New-Scenario
        $parameters = New-Input "unconfigured-$setting" @($md5)
        $placeholder = switch ($setting) {
            'TenantId' { 'YOUR-TENANT-ID' }
            'AppId' { 'YOUR-APP-ID' }
            'AppSecret' { 'YOUR-APP-SECRET' }
        }
        $unconfiguredText = $configuredText -replace (
            '(?m)^\$' + $setting + " = '[^']*'"
        ), ("`$" + $setting + " = '$placeholder'")
        $unconfiguredText | Set-Content -LiteralPath $scriptUnderTest
        Assert-Fails { & $scriptUnderTest @parameters -WhatIf } ('Set .*' + $setting)
        Assert-True ($global:MdeOfflineScenario.Calls.Count -eq 0) 'Unconfigured credentials rejected before authentication'
        $script:passed++
    }
    $configuredText | Set-Content -LiteralPath $scriptUnderTest

    New-Scenario
    $parameters = New-Input 'preview' @(" $($md5.ToUpperInvariant()) ", $md5, $sha1, $sha256, $missing)
    $global:MdeOfflineScenario.Indicators = @(
        (New-Indicator '1' $md5),
        (New-Indicator '2' $md5),
        (New-Indicator '3' $sha1 'FileSha1'),
        (New-Indicator '4' $sha256 'FileSha256'),
        (New-Indicator '5' $sha1 'CertificateThumbprint'),
        (New-Indicator '6' ('e' * 32)),
        (New-Indicator '1' $md5)
    )
    & $scriptUnderTest @parameters -WhatIf
    $report = @(Import-Csv $parameters.ReportPath)
    Assert-True ($global:MdeOfflineScenario.Posts.Count -eq 0) 'WhatIf never deletes'
    Assert-True (@($report | Where-Object Status -eq 'WouldDelete').Count -eq 4) 'Normalization, multiple IDs and deduplication'
    Assert-True (@($report | Where-Object Status -eq 'NotFound').Count -eq 1) 'Unmatched hashes reported'
    Assert-True ('5' -notin $report.IndicatorId -and '6' -notin $report.IndicatorId) 'Unrelated types and values excluded'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'batches' @($md5)
    $global:MdeOfflineScenario.Indicators = @(1..1001 | ForEach-Object { New-Indicator "$_" $md5 })
    & $scriptUnderTest @parameters -Confirm:$false
    Assert-True (($global:MdeOfflineScenario.Posts | ForEach-Object { $_.IndicatorIds.Count }) -join ',' -eq '500,500,1') '500/500/1 batch partition'
    $report = @(Import-Csv $parameters.ReportPath)
    Assert-True (@($report | Where-Object Status -eq 'Deleted').Count -eq 1001) 'Successful deletion report'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'pagination' @($md5)
    $global:MdeOfflineScenario.Indicators = @(1..10001 | ForEach-Object { New-Indicator "$_" $md5 })
    & $scriptUnderTest @parameters -WhatIf
    Assert-True ($global:MdeOfflineScenario.GetCalls -eq 2) 'Reads more than one indicator page'
    Assert-True (@(Import-Csv $parameters.ReportPath).Count -eq 10001) 'All pages matched before deletion'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'invalid' @($md5, 'not-a-hash', '')
    Assert-Fails { & $scriptUnderTest @parameters -Confirm:$false } 'Invalid or empty hashes'
    Assert-True ($global:MdeOfflineScenario.Calls.Count -eq 0) 'Invalid CSV rejected before authentication'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'missing-column' @($md5)
    Assert-Fails { & $scriptUnderTest @parameters -HashColumn 'Absent' -Confirm:$false } 'was not found'
    Assert-True ($global:MdeOfflineScenario.Calls.Count -eq 0) 'Missing column rejected before authentication'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'report-exists' @($md5)
    'preserve me' | Set-Content $parameters.ReportPath
    Assert-Fails { & $scriptUnderTest @parameters -Confirm:$false } 'Report already exists'
    Assert-True ((Get-Content $parameters.ReportPath) -eq 'preserve me') 'Existing report preserved'
    Assert-True ($global:MdeOfflineScenario.Calls.Count -eq 0) 'Report collision fails before authentication'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'not-found' @($missing)
    & $scriptUnderTest @parameters -Confirm:$false
    Assert-True ($global:MdeOfflineScenario.Posts.Count -eq 0) 'No matches never sends empty batch'
    Assert-True ((Import-Csv $parameters.ReportPath).Status -eq 'NotFound') 'No-match report'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'retry' @($md5)
    $global:MdeOfflineScenario.Indicators = @((New-Indicator '1' $md5))
    $global:MdeOfflineScenario.GetFailures = 1
    $global:MdeOfflineScenario.FailAtPost = 1
    $global:MdeOfflineScenario.PostStatus = 429
    & $scriptUnderTest @parameters -Confirm:$false
    Assert-True ($global:MdeOfflineScenario.GetCalls -eq 2 -and $global:MdeOfflineScenario.Posts.Count -eq 2) 'Read 503 and deletion 429 retried'
    Assert-True ((Import-Csv $parameters.ReportPath).Status -eq 'Deleted') 'Retried deletion confirmed'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'custom-csv' @($md5)
    [pscustomobject]@{ Digest = $md5; Description = 'semicolon; in quoted value' } |
        Export-Csv -LiteralPath $parameters.CsvPath -Delimiter ';' -NoTypeInformation
    $global:MdeOfflineScenario.Indicators = @((New-Indicator '1' $md5))
    & $scriptUnderTest @parameters -HashColumn Digest -Delimiter ';' -WhatIf
    Assert-True ((Import-Csv $parameters.ReportPath).Status -eq 'WouldDelete') 'Custom column and delimiter supported'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'read-failure' @($md5)
    $global:MdeOfflineScenario.GetFailures = 6
    Assert-Fails { & $scriptUnderTest @parameters -Confirm:$false } 'Simulated read failure'
    Assert-True ($global:MdeOfflineScenario.GetCalls -eq 6) 'Read retries are bounded'
    Assert-True ($global:MdeOfflineScenario.Posts.Count -eq 0) 'Failed inventory never deletes'
    $script:passed++

    New-Scenario
    $parameters = New-Input 'unexpected-status' @($md5)
    $global:MdeOfflineScenario.Indicators = @((New-Indicator '1' $md5))
    $global:MdeOfflineScenario.SuccessStatus = 200
    Assert-Fails { & $scriptUnderTest @parameters -Confirm:$false } 'Unexpected deletion response HTTP 200'
    Assert-True ($global:MdeOfflineScenario.Posts.Count -eq 1) 'Unexpected successful response not retried'
    Assert-True ((Import-Csv $parameters.ReportPath).Status -eq 'OutcomeUnknown') 'Only HTTP 204 confirms deletion'
    $script:passed++

    foreach ($status in @(0, 500, 404, 403)) {
        New-Scenario
        $parameters = New-Input "failure-$status" @($md5)
        $global:MdeOfflineScenario.Indicators = @(1..1001 | ForEach-Object { New-Indicator "$_" $md5 })
        $global:MdeOfflineScenario.FailAtPost = 2
        $global:MdeOfflineScenario.PostStatus = $status
        Assert-Fails { & $scriptUnderTest @parameters -Confirm:$false } 'Simulated'
        Assert-True ($global:MdeOfflineScenario.Posts.Count -eq 2) "Deletion $status not retried; later batch not attempted"
        $report = @(Import-Csv $parameters.ReportPath)
        Assert-True (@($report | Where-Object Status -eq 'Deleted').Count -eq 500) 'Prior successes retained'
        Assert-True (@($report | Where-Object Status -eq 'OutcomeUnknown').Count -eq 500) 'Unconfirmed batch not marked successful'
        Assert-True (@($report | Where-Object Status -eq 'Pending').Count -eq 1) 'Unattempted batch remains pending'
        $script:passed++
    }
    Write-Host "Passed $script:passed offline regression scenarios."
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force
    Remove-Variable -Name MdeOfflineScenario -Scope Global
}
