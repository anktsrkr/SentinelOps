[CmdletBinding()]
param(
    [string]$BaseUrl = "https://sentinelops-checkout.flyasp.net",
    [string]$OpsKey = "",
    [Parameter(Mandatory = $true)]
    [ValidateSet("bad-deploy", "code-bug", "pool-exhaustion", "clear")]
    [string]$Scenario,
    [ValidateRange(0, 500)]
    [int]$TrafficCount = 10,
    [switch]$SkipTraffic
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 on Windows PowerShell 5.1.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch {
    # Ignore if runtime manages TLS automatically.
}

$trimmedBaseUrl = $BaseUrl.TrimEnd("/")

$effectiveOpsKey = $OpsKey
if ([string]::IsNullOrWhiteSpace($effectiveOpsKey) -and -not [string]::IsNullOrWhiteSpace($env:CHECKOUT_OPS_KEY)) {
    $effectiveOpsKey = $env:CHECKOUT_OPS_KEY
}

function Invoke-HttpJson {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers = @{},
        [string]$Body = "",
        [int]$TimeoutSec = 15
    )

    $params = @{
        Method             = $Method
        Uri                = $Uri
        Headers            = $Headers
        TimeoutSec         = $TimeoutSec
        UseBasicParsing    = $true
        ContentType        = "application/json"
    }

    if (-not [string]::IsNullOrEmpty($Body)) {
        $params["Body"] = $Body
    }

    try {
        $response = Invoke-WebRequest @params
        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content    = [string]$response.Content
            Headers    = $response.Headers
            Error      = $null
        }
    }
    catch {
        $ex = $_.Exception
        if ($ex.PSObject.Properties["Response"] -and $null -ne $ex.Response) {
            $httpResp = $ex.Response
            $statusCode = 0
            try { $statusCode = [int]$httpResp.StatusCode } catch { $statusCode = 0 }

            $content = ""
            try {
                $stream = $httpResp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    try {
                        $content = $reader.ReadToEnd()
                    }
                    finally {
                        $reader.Close()
                    }
                }
            }
            catch {
                $content = ""
            }

            return [PSCustomObject]@{
                StatusCode = $statusCode
                Content    = $content
                Headers    = $httpResp.Headers
                Error      = $ex.Message
            }
        }

        return [PSCustomObject]@{
            StatusCode = 0
            Content    = ""
            Headers    = $null
            Error      = $ex.Message
        }
    }
}

function Try-ParseJson {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }
    try {
        return ($Text | ConvertFrom-Json)
    }
    catch {
        return $null
    }
}

function Get-ObjectPropertyValue {
    param(
        $Object,
        [string[]]$Names
    )
    if ($null -eq $Object) {
        return $null
    }
    foreach ($name in $Names) {
        $prop = $Object.PSObject.Properties[$name]
        if ($null -ne $prop -and $null -ne $prop.Value -and -not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
            return [string]$prop.Value
        }
    }
    return $null
}

Write-Host "Target: $trimmedBaseUrl | Scenario: $Scenario"

# Step 1: Call POST /ops/faults/inject when key is supplied.
$injectResult = $null
$reportedRelease = "unknown"
$reportedFaultMode = "unknown"

if ([string]::IsNullOrWhiteSpace($effectiveOpsKey)) {
    Write-Warning "No OpsKey provided and `$env:CHECKOUT_OPS_KEY is empty. Skipping POST /ops/faults/inject."
    Write-Host "To inject or clear faults, re-run with:"
    Write-Host "  `$env:CHECKOUT_OPS_KEY = '<your-ops-key>'"
    Write-Host "  .\k6\inject-scenario.ps1 -Scenario $Scenario"
    Write-Host "Or pass -OpsKey '<your-ops-key>' directly (avoid committing secrets or saving them in shell history)."
}
else {
    $injectUri = "$trimmedBaseUrl/ops/faults/inject"
    $injectPayload = if ($Scenario -eq "clear") {
        @{ faultMode = "none"; enabled = $false }
    }
    else {
        @{ faultMode = $Scenario; enabled = $true }
    }
    $injectBody = ($injectPayload | ConvertTo-Json -Compress)
    $injectHeaders = @{
        Authorization = "Bearer $effectiveOpsKey"
    }

    Write-Host "Calling POST /ops/faults/inject (Bearer auth supplied)..."
    $injectResult = Invoke-HttpJson -Method "POST" -Uri $injectUri -Headers $injectHeaders -Body $injectBody -TimeoutSec 15

    $injectJson = Try-ParseJson -Text $injectResult.Content
    $rel = Get-ObjectPropertyValue -Object $injectJson -Names @("releaseVersion", "release_version", "version")
    $fm = Get-ObjectPropertyValue -Object $injectJson -Names @("faultMode", "fault_mode", "mode", "scenario")
    if ($null -ne $rel) { $reportedRelease = $rel }
    if ($null -ne $fm) { $reportedFaultMode = $fm }

    if ($injectResult.StatusCode -ge 200 -and $injectResult.StatusCode -lt 300) {
        Write-Host ("Fault inject HTTP {0} | release={1} | fault_mode={2}" -f $injectResult.StatusCode, $reportedRelease, $reportedFaultMode)
    }
    else {
        Write-Warning ("Fault inject returned HTTP {0}. {1}" -f $injectResult.StatusCode, $injectResult.Error)
    }
}

# Step 2: Send sample checkout traffic unless skipped.
if ($SkipTraffic -or $TrafficCount -eq 0) {
    Write-Host "Skipping sample traffic."
    return
}

$submitUri = "$trimmedBaseUrl/api/checkout/submit"
$statusCounts = @{}
$releaseSet = New-Object System.Collections.Generic.HashSet[string]
$faultModeSet = New-Object System.Collections.Generic.HashSet[string]
$timeoutSec = if ($Scenario -eq "pool-exhaustion") { 25 } else { 15 }

Write-Host "Sending $TrafficCount sample POST /api/checkout/submit request(s) for scenario '$Scenario'..."

for ($i = 1; $i -le $TrafficCount; $i++) {
    $taxExempt = $false
    $promoCode = "SAVE10"

    if ($Scenario -eq "bad-deploy") {
        $taxExempt = (($i % 2) -eq 0)
    }
    elseif ($Scenario -eq "code-bug") {
        if (($i % 2) -eq 0) {
            $promoCode = "LEGACY_NULL_META"
        }
    }

    $payloadObj = @{
        customerEmail = "inject-$Scenario-$i@sentinelops.example"
        amountCents   = 2500 + ($i * 100)
        currency      = "EUR"
        taxExempt     = $taxExempt
        promoCode     = $promoCode
    }
    $payloadJson = $payloadObj | ConvertTo-Json -Compress

    $res = Invoke-HttpJson -Method "POST" -Uri $submitUri -Body $payloadJson -TimeoutSec $timeoutSec
    $statusKey = [string]$res.StatusCode
    if ($statusCounts.ContainsKey($statusKey)) {
        $statusCounts[$statusKey] = $statusCounts[$statusKey] + 1
    }
    else {
        $statusCounts[$statusKey] = 1
    }

    $bodyJson = Try-ParseJson -Text $res.Content
    $relVal = Get-ObjectPropertyValue -Object $bodyJson -Names @("releaseVersion", "release_version")
    $fmVal = Get-ObjectPropertyValue -Object $bodyJson -Names @("faultMode", "fault_mode")

    if ($null -eq $relVal -and $null -ne $res.Headers) {
        try { $relVal = [string]$res.Headers["X-Release-Version"] } catch { $relVal = $null }
    }
    if ($null -eq $fmVal -and $null -ne $res.Headers) {
        try { $fmVal = [string]$res.Headers["X-Fault-Mode"] } catch { $fmVal = $null }
    }

    if (-not [string]::IsNullOrWhiteSpace($relVal)) { [void]$releaseSet.Add($relVal) }
    if (-not [string]::IsNullOrWhiteSpace($fmVal)) { [void]$faultModeSet.Add($fmVal) }
}

if ($releaseSet.Count -eq 0 -and $reportedRelease -ne "unknown") {
    [void]$releaseSet.Add($reportedRelease)
}
if ($faultModeSet.Count -eq 0 -and $reportedFaultMode -ne "unknown") {
    [void]$faultModeSet.Add($reportedFaultMode)
}

$releasesDisplay = if ($releaseSet.Count -gt 0) { ($releaseSet -join ", ") } else { "unknown" }
$faultModesDisplay = if ($faultModeSet.Count -gt 0) { ($faultModeSet -join ", ") } else { "unknown" }

Write-Host ""
Write-Host "=== Summary ==="
Write-Host "Scenario       : $Scenario"
Write-Host "Release Version: $releasesDisplay"
Write-Host "Fault Mode     : $faultModesDisplay"
Write-Host "Requests Sent  : $TrafficCount"
Write-Host "HTTP Statuses  :"
foreach ($key in ($statusCounts.Keys | Sort-Object)) {
    Write-Host ("  {0} : {1}" -f $key, $statusCounts[$key])
}
