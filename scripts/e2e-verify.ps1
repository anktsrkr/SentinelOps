[CmdletBinding()]
param(
    [string]$WebBaseUrl = "https://sentinelops-web.flyasp.net",
    [string]$AgentsBaseUrl = "https://sentinelops-agents.flyasp.net",
    [string]$McpBaseUrl = "https://sentinelops-mcp.tryasp.net",
    [string]$CheckoutBaseUrl = "https://sentinelops-checkout.flyasp.net",
    [string]$GrafanaWebhookSecret = "",
    [string]$SlackSigningSecret = "",
    [string]$GitHubWebhookSecret = "",
    [switch]$SendSyntheticAlert,
    [int]$TimeoutSec = 20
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

$webBase = $WebBaseUrl.TrimEnd("/")
$agentsBase = $AgentsBaseUrl.TrimEnd("/")
$mcpBase = $McpBaseUrl.TrimEnd("/")
$checkoutBase = $CheckoutBaseUrl.TrimEnd("/")

$effectiveGrafanaSecret = $GrafanaWebhookSecret
if ([string]::IsNullOrWhiteSpace($effectiveGrafanaSecret) -and -not [string]::IsNullOrWhiteSpace($env:GRAFANA_WEBHOOK_SECRET)) {
    $effectiveGrafanaSecret = $env:GRAFANA_WEBHOOK_SECRET
}

$effectiveSlackSecret = $SlackSigningSecret
if ([string]::IsNullOrWhiteSpace($effectiveSlackSecret) -and -not [string]::IsNullOrWhiteSpace($env:SLACK_SIGNING_SECRET)) {
    $effectiveSlackSecret = $env:SLACK_SIGNING_SECRET
}

$effectiveGitHubSecret = $GitHubWebhookSecret
if ([string]::IsNullOrWhiteSpace($effectiveGitHubSecret) -and -not [string]::IsNullOrWhiteSpace($env:DEMO_GITHUB_WEBHOOK_SECRET)) {
    $effectiveGitHubSecret = $env:DEMO_GITHUB_WEBHOOK_SECRET
}

$results = New-Object System.Collections.Generic.List[object]

function Add-CheckResult {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][ValidateSet("PASS", "FAIL", "SKIP")][string]$Status,
        [Parameter(Mandatory = $true)][string]$Detail
    )

    $results.Add([PSCustomObject]@{
        Check  = $Check
        Status = $Status
        Detail = $Detail
    })
}

function Invoke-HttpRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers = @{},
        [string]$Body = "",
        [string]$ContentType = "application/json",
        [int]$Timeout = $TimeoutSec
    )

    $params = @{
        Method          = $Method
        Uri             = $Uri
        TimeoutSec      = $Timeout
        UseBasicParsing = $true
    }

    if ($Headers.Count -gt 0) {
        $params["Headers"] = $Headers
    }

    if ($Method -ne "GET" -and $Method -ne "HEAD") {
        $params["ContentType"] = $ContentType
        $params["Body"] = $Body
    }

    try {
        $response = Invoke-WebRequest @params
        $rawContent = ""
        if ($null -ne $response.Content) {
            if ($response.Content -is [byte[]]) {
                $rawContent = [System.Text.Encoding]::UTF8.GetString($response.Content)
            }
            else {
                $rawContent = [string]$response.Content
            }
        }

        return [PSCustomObject]@{
            StatusCode = [int]$response.StatusCode
            Content    = $rawContent
            Error      = $null
        }
    }
    catch {
        $ex = $_.Exception
        if ($null -ne $ex.PSObject.Properties["Response"] -and $null -ne $ex.Response) {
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
                Error      = $ex.Message
            }
        }

        return [PSCustomObject]@{
            StatusCode = 0
            Content    = ""
            Error      = $ex.Message
        }
    }
}

function Try-ParseJson {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return [PSCustomObject]@{
            Ok      = $false
            IsArray = $false
            Value   = $null
        }
    }

    $trimmed = $Text.Trim()
    try {
        $parsed = ConvertFrom-Json -InputObject $trimmed
        $isArr = $trimmed.StartsWith("[")
        return [PSCustomObject]@{
            Ok      = $true
            IsArray = $isArr
            Value   = $parsed
        }
    }
    catch {
        return [PSCustomObject]@{
            Ok      = $false
            IsArray = $false
            Value   = $null
        }
    }
}

function Get-PropValue {
    param(
        $Object,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $Object) {
        return [PSCustomObject]@{
            Exists = $false
            Value  = $null
        }
    }

    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return [PSCustomObject]@{
            Exists = $false
            Value  = $null
        }
    }

    return [PSCustomObject]@{
        Exists = $true
        Value  = $prop.Value
    }
}

function Test-GetStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Uri,
        [int]$ExpectedStatus = 200
    )

    $res = Invoke-HttpRequest -Method "GET" -Uri $Uri
    if ($res.StatusCode -eq $ExpectedStatus) {
        Add-CheckResult -Check $Check -Status "PASS" -Detail ("HTTP {0}" -f $res.StatusCode)
    }
    else {
        $extra = ""
        if ($res.StatusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.Error)) {
            $extra = " ($($res.Error))"
        }
        Add-CheckResult -Check $Check -Status "FAIL" -Detail ("Expected HTTP {0}, got HTTP {1}{2}" -f $ExpectedStatus, $res.StatusCode, $extra)
    }
}

function Test-GetJsonArray {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Uri,
        [int]$ExpectedCount = -1
    )

    $res = Invoke-HttpRequest -Method "GET" -Uri $Uri
    if ($res.StatusCode -ne 200) {
        $extra = ""
        if ($res.StatusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.Error)) {
            $extra = " ($($res.Error))"
        }
        Add-CheckResult -Check $Check -Status "FAIL" -Detail ("Expected HTTP 200, got HTTP {0}{1}" -f $res.StatusCode, $extra)
        return
    }

    $parsed = Try-ParseJson -Text $res.Content
    if (-not $parsed.Ok -or -not $parsed.IsArray) {
        Add-CheckResult -Check $Check -Status "FAIL" -Detail "HTTP 200 but body is not a valid JSON array"
        return
    }

    $count = 0
    if ($null -ne $parsed.Value) {
        $count = @($parsed.Value).Count
    }

    if ($ExpectedCount -ge 0 -and $count -ne $ExpectedCount) {
        Add-CheckResult -Check $Check -Status "FAIL" -Detail ("HTTP 200 JSON array count={0}, expected {1}" -f $count, $ExpectedCount)
        return
    }

    Add-CheckResult -Check $Check -Status "PASS" -Detail ("HTTP 200 JSON array count={0}" -f $count)
}

function Test-ExpectUnauthorized {
    param(
        [Parameter(Mandatory = $true)][string]$Check,
        [Parameter(Mandatory = $true)][string]$Uri,
        [string]$Body = "{}",
        [string]$ContentType = "application/json",
        [hashtable]$Headers = @{}
    )

    $res = Invoke-HttpRequest -Method "POST" -Uri $Uri -Headers $Headers -Body $Body -ContentType $ContentType
    if ($res.StatusCode -eq 401) {
        Add-CheckResult -Check $Check -Status "PASS" -Detail "HTTP 401"
    }
    else {
        $extra = ""
        if ($res.StatusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.Error)) {
            $extra = " ($($res.Error))"
        }
        Add-CheckResult -Check $Check -Status "FAIL" -Detail ("Expected HTTP 401, got HTTP {0}{1}" -f $res.StatusCode, $extra)
    }
}

function Compute-HmacSha256HexLower {
    param(
        [Parameter(Mandatory = $true)][string]$Secret,
        [Parameter(Mandatory = $true)][string]$Payload
    )

    $secretBytes = [System.Text.Encoding]::UTF8.GetBytes($Secret)
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($Payload)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$secretBytes)
    try {
        $hashBytes = $hmac.ComputeHash($payloadBytes)
    }
    finally {
        $hmac.Dispose()
    }

    return ([System.BitConverter]::ToString($hashBytes).Replace("-", "").ToLowerInvariant())
}

function Get-UnixTimestampSeconds {
    return [long][System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

# ==============================================================================
# 1. Public health & discovery checks
# ==============================================================================

Test-GetStatus -Check "web/health" -Uri "$webBase/health"
Test-GetStatus -Check "web/health/db" -Uri "$webBase/health/db"
Test-GetStatus -Check "web/health/redis" -Uri "$webBase/health/redis"
Test-GetJsonArray -Check "web/api/incidents" -Uri "$webBase/api/incidents"
Test-GetJsonArray -Check "web/api/agents" -Uri "$webBase/api/agents" -ExpectedCount 5
Test-GetJsonArray -Check "web/api/audit" -Uri "$webBase/api/audit"

Test-GetStatus -Check "agents/health" -Uri "$agentsBase/health"
Test-GetStatus -Check "agents/health/redis" -Uri "$agentsBase/health/redis"

# agents/root detailed assertions
$agentsRootRes = Invoke-HttpRequest -Method "GET" -Uri "$agentsBase/"
if ($agentsRootRes.StatusCode -ne 200) {
    $extra = ""
    if ($agentsRootRes.StatusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($agentsRootRes.Error)) {
        $extra = " ($($agentsRootRes.Error))"
    }
    Add-CheckResult -Check "agents/root" -Status "FAIL" -Detail ("Expected HTTP 200, got HTTP {0}{1}" -f $agentsRootRes.StatusCode, $extra)
}
else {
    $agentsParsed = Try-ParseJson -Text $agentsRootRes.Content
    if (-not $agentsParsed.Ok -or $null -eq $agentsParsed.Value) {
        Add-CheckResult -Check "agents/root" -Status "FAIL" -Detail "HTTP 200 but body is not valid JSON"
    }
    else {
        $rootObj = $agentsParsed.Value
        $failures = New-Object System.Collections.Generic.List[string]

        foreach ($boolProp in @("authConfigured", "signingConfigured", "llmConfigured", "redisConfigured", "postgresConfigured")) {
            $p = Get-PropValue -Object $rootObj -Name $boolProp
            if (-not $p.Exists -or $p.Value -ne $true) {
                $valDisplay = if ($p.Exists) { [string]$p.Value } else { "<missing>" }
                $failures.Add("$boolProp=$valDisplay")
            }
        }

        $signingErr = Get-PropValue -Object $rootObj -Name "signingError"
        if (-not $signingErr.Exists -or $null -ne $signingErr.Value) {
            $valDisplay = if ($signingErr.Exists) { [string]$signingErr.Value } else { "<missing>" }
            $failures.Add("signingError=$valDisplay")
        }

        $skillsProp = Get-PropValue -Object $rootObj -Name "skillsLoaded"
        $skillsCount = -1
        if ($skillsProp.Exists -and $null -ne $skillsProp.Value) {
            $skillsCount = [int]$skillsProp.Value
        }
        if ($skillsCount -lt 6) {
            $failures.Add("skillsLoaded=$skillsCount (<6)")
        }

        $agentsListProp = Get-PropValue -Object $rootObj -Name "agents"
        $verifiedCount = 0
        $totalAgents = 0
        if ($agentsListProp.Exists -and $null -ne $agentsListProp.Value) {
            $agentsArr = @($agentsListProp.Value)
            $totalAgents = $agentsArr.Count
            foreach ($agentItem in $agentsArr) {
                $vp = Get-PropValue -Object $agentItem -Name "verified"
                if ($vp.Exists -and $vp.Value -eq $true) {
                    $verifiedCount++
                }
            }
        }
        if ($totalAgents -ne 5 -or $verifiedCount -ne 5) {
            $failures.Add("agents verified=$verifiedCount/$totalAgents (expected 5/5)")
        }

        if ($failures.Count -eq 0) {
            Add-CheckResult -Check "agents/root" -Status "PASS" -Detail ("HTTP 200; auth/signing/llm/redis/pg ok; skills={0}; agents=5/5 verified" -f $skillsCount)
        }
        else {
            Add-CheckResult -Check "agents/root" -Status "FAIL" -Detail ($failures -join "; ")
        }
    }
}

Test-GetStatus -Check "agents/triage/card" -Uri "$agentsBase/a2a/triage/.well-known/agent-card.json"

Test-GetStatus -Check "mcp/health" -Uri "$mcpBase/health"

# mcp/root detailed assertions
$mcpRootRes = Invoke-HttpRequest -Method "GET" -Uri "$mcpBase/"
if ($mcpRootRes.StatusCode -ne 200) {
    $extra = ""
    if ($mcpRootRes.StatusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($mcpRootRes.Error)) {
        $extra = " ($($mcpRootRes.Error))"
    }
    Add-CheckResult -Check "mcp/root" -Status "FAIL" -Detail ("Expected HTTP 200, got HTTP {0}{1}" -f $mcpRootRes.StatusCode, $extra)
}
else {
    $mcpParsed = Try-ParseJson -Text $mcpRootRes.Content
    if (-not $mcpParsed.Ok -or $null -eq $mcpParsed.Value) {
        Add-CheckResult -Check "mcp/root" -Status "FAIL" -Detail "HTTP 200 but body is not valid JSON"
    }
    else {
        $mcpObj = $mcpParsed.Value
        $mcpFailures = New-Object System.Collections.Generic.List[string]

        foreach ($boolProp in @("authConfigured", "outboundSigningConfigured")) {
            $p = Get-PropValue -Object $mcpObj -Name $boolProp
            if (-not $p.Exists -or $p.Value -ne $true) {
                $valDisplay = if ($p.Exists) { [string]$p.Value } else { "<missing>" }
                $mcpFailures.Add("$boolProp=$valDisplay")
            }
        }

        $outErr = Get-PropValue -Object $mcpObj -Name "outboundSigningError"
        if (-not $outErr.Exists -or $null -ne $outErr.Value) {
            $valDisplay = if ($outErr.Exists) { [string]$outErr.Value } else { "<missing>" }
            $mcpFailures.Add("outboundSigningError=$valDisplay")
        }

        if ($mcpFailures.Count -eq 0) {
            Add-CheckResult -Check "mcp/root" -Status "PASS" -Detail "HTTP 200; auth/outboundSigning ok"
        }
        else {
            Add-CheckResult -Check "mcp/root" -Status "FAIL" -Detail ($mcpFailures -join "; ")
        }
    }
}

Test-GetStatus -Check "checkout/health" -Uri "$checkoutBase/health"
Test-GetStatus -Check "checkout/health/db" -Uri "$checkoutBase/health/db"

# ==============================================================================
# 2. Fail-closed 401 checks
# ==============================================================================

Test-ExpectUnauthorized -Check "auth/mcp/observability" -Uri "$mcpBase/mcp/observability" -Body "{}"
Test-ExpectUnauthorized -Check "auth/agents/orchestrator/run" -Uri "$agentsBase/orchestrator/incidents/run" -Body "{}"
Test-ExpectUnauthorized -Check "auth/agents/a2a/triage" -Uri "$agentsBase/a2a/triage" -Body "{}"
Test-ExpectUnauthorized -Check "auth/web/approvals/decide" -Uri "$webBase/api/approvals/probe/decide" -Body "{}"
Test-ExpectUnauthorized -Check "auth/web/webhooks/slack" -Uri "$webBase/webhooks/slack/interactions" -Body "payload={}" -ContentType "application/x-www-form-urlencoded"
Test-ExpectUnauthorized -Check "auth/web/webhooks/github" -Uri "$webBase/webhooks/github" -Body "{}"
Test-ExpectUnauthorized -Check "auth/checkout/ops/pool/recycle" -Uri "$checkoutBase/ops/pool/recycle" -Body "{}"

# ==============================================================================
# 3. Optional signed webhook verification checks
# ==============================================================================

# Alertmanager webhook
if ([string]::IsNullOrWhiteSpace($effectiveGrafanaSecret)) {
    Add-CheckResult -Check "webhook/alertmanager/forged" -Status "SKIP" -Detail "GRAFANA_WEBHOOK_SECRET not provided"
    Add-CheckResult -Check "webhook/alertmanager/synthetic" -Status "SKIP" -Detail "GRAFANA_WEBHOOK_SECRET not provided"
}
else {
    $forgedAmHeaders = @{
        "X-SentinelOps-Webhook-Secret" = "wrong-probe"
    }
    Test-ExpectUnauthorized -Check "webhook/alertmanager/forged" -Uri "$webBase/webhooks/alertmanager" -Body "{}" -Headers $forgedAmHeaders

    if (-not $SendSyntheticAlert) {
        Add-CheckResult -Check "webhook/alertmanager/synthetic" -Status "SKIP" -Detail "Pass -SendSyntheticAlert to emit synthetic alert"
    }
    else {
        $fp = "e2e-verify-$(Get-Date -Format yyyyMMddHHmmss)"
        $amPayloadObj = @{
            status = "firing"
            alerts = @(
                @{
                    status      = "firing"
                    fingerprint = $fp
                    labels      = @{
                        alertname    = "E2EVerifySynthetic"
                        service_name = "sentinelops-checkout"
                        severity     = "warning"
                    }
                    annotations = @{
                        summary = "DivideByZeroException in TaxCalculator.cs:14 (synthetic E2E check)"
                    }
                }
            )
        }
        $amBody = $amPayloadObj | ConvertTo-Json -Depth 6 -Compress
        $amHeaders = @{
            "X-SentinelOps-Webhook-Secret" = $effectiveGrafanaSecret.Trim()
        }
        $amRes = Invoke-HttpRequest -Method "POST" -Uri "$webBase/webhooks/alertmanager" -Headers $amHeaders -Body $amBody -ContentType "application/json"
        $amParsed = Try-ParseJson -Text $amRes.Content
        $amStatusProp = if ($amParsed.Ok) { Get-PropValue -Object $amParsed.Value -Name "status" } else { [PSCustomObject]@{ Exists = $false; Value = $null } }
        $amStatusVal = if ($amStatusProp.Exists) { [string]$amStatusProp.Value } else { "" }

        if (($amRes.StatusCode -eq 200 -or $amRes.StatusCode -eq 202) -and $amStatusVal -eq "accepted") {
            Add-CheckResult -Check "webhook/alertmanager/synthetic" -Status "PASS" -Detail ("HTTP {0}; status=accepted; fingerprint={1}" -f $amRes.StatusCode, $fp)
        }
        else {
            Add-CheckResult -Check "webhook/alertmanager/synthetic" -Status "FAIL" -Detail ("Expected HTTP 200/202 status=accepted, got HTTP {0} status='{1}'" -f $amRes.StatusCode, $amStatusVal)
        }
    }
}

# Slack HMAC-SHA256 webhook
if ([string]::IsNullOrWhiteSpace($effectiveSlackSecret)) {
    Add-CheckResult -Check "webhook/slack/replay" -Status "SKIP" -Detail "SLACK_SIGNING_SECRET not provided"
    Add-CheckResult -Check "webhook/slack/valid-hmac" -Status "SKIP" -Detail "SLACK_SIGNING_SECRET not provided"
}
else {
    $slackSecretTrimmed = $effectiveSlackSecret.Trim()
    $slackBody = 'payload={"type":"block_actions","actions":[{"action_id":"unknown_probe","value":"{}"}]}'

    # Replay check (now - 600s)
    $staleTs = [string]((Get-UnixTimestampSeconds) - 600)
    $staleSig = "v0=" + (Compute-HmacSha256HexLower -Secret $slackSecretTrimmed -Payload "v0:${staleTs}:${slackBody}")
    $staleHeaders = @{
        "X-Slack-Request-Timestamp" = $staleTs
        "X-Slack-Signature"         = $staleSig
    }
    Test-ExpectUnauthorized -Check "webhook/slack/replay" -Uri "$webBase/webhooks/slack/interactions" -Headers $staleHeaders -Body $slackBody -ContentType "application/x-www-form-urlencoded"

    # Fresh signature acceptance check (non-mutating; expects 400 unsupported action)
    $freshTs = [string](Get-UnixTimestampSeconds)
    $freshSig = "v0=" + (Compute-HmacSha256HexLower -Secret $slackSecretTrimmed -Payload "v0:${freshTs}:${slackBody}")
    $freshHeaders = @{
        "X-Slack-Request-Timestamp" = $freshTs
        "X-Slack-Signature"         = $freshSig
    }
    $slackRes = Invoke-HttpRequest -Method "POST" -Uri "$webBase/webhooks/slack/interactions" -Headers $freshHeaders -Body $slackBody -ContentType "application/x-www-form-urlencoded"
    if ($slackRes.StatusCode -eq 400) {
        Add-CheckResult -Check "webhook/slack/valid-hmac" -Status "PASS" -Detail "HTTP 400 (HMAC accepted; unknown action rejected)"
    }
    else {
        Add-CheckResult -Check "webhook/slack/valid-hmac" -Status "FAIL" -Detail ("Expected HTTP 400, got HTTP {0}" -f $slackRes.StatusCode)
    }
}

# GitHub HMAC-SHA256 webhook
if ([string]::IsNullOrWhiteSpace($effectiveGitHubSecret)) {
    Add-CheckResult -Check "webhook/github/forged" -Status "SKIP" -Detail "DEMO_GITHUB_WEBHOOK_SECRET not provided"
    Add-CheckResult -Check "webhook/github/ping" -Status "SKIP" -Detail "DEMO_GITHUB_WEBHOOK_SECRET not provided"
}
else {
    $ghSecretTrimmed = $effectiveGitHubSecret.Trim()
    $ghBody = '{"zen":"e2e-verify"}'

    # Forged signature check
    $forgedGhSig = "sha256=" + ("0" * 64)
    $forgedGhHeaders = @{
        "X-Hub-Signature-256" = $forgedGhSig
        "X-GitHub-Event"      = "ping"
    }
    Test-ExpectUnauthorized -Check "webhook/github/forged" -Uri "$webBase/webhooks/github" -Headers $forgedGhHeaders -Body $ghBody -ContentType "application/json"

    # Valid ping check
    $validGhSig = "sha256=" + (Compute-HmacSha256HexLower -Secret $ghSecretTrimmed -Payload $ghBody)
    $validGhHeaders = @{
        "X-Hub-Signature-256" = $validGhSig
        "X-GitHub-Event"      = "ping"
    }
    $ghRes = Invoke-HttpRequest -Method "POST" -Uri "$webBase/webhooks/github" -Headers $validGhHeaders -Body $ghBody -ContentType "application/json"
    $ghParsed = Try-ParseJson -Text $ghRes.Content
    $ghStatusProp = if ($ghParsed.Ok) { Get-PropValue -Object $ghParsed.Value -Name "status" } else { [PSCustomObject]@{ Exists = $false; Value = $null } }
    $ghStatusVal = if ($ghStatusProp.Exists) { [string]$ghStatusProp.Value } else { "" }

    if ($ghRes.StatusCode -eq 200 -and $ghStatusVal -eq "accepted") {
        Add-CheckResult -Check "webhook/github/ping" -Status "PASS" -Detail "HTTP 200; status=accepted"
    }
    else {
        Add-CheckResult -Check "webhook/github/ping" -Status "FAIL" -Detail ("Expected HTTP 200 status=accepted, got HTTP {0} status='{1}'" -f $ghRes.StatusCode, $ghStatusVal)
    }
}

# ==============================================================================
# 4. Summary & exit code
# ==============================================================================

$results | Format-Table -AutoSize

$passCount = @($results | Where-Object { $_.Status -eq "PASS" }).Count
$failCount = @($results | Where-Object { $_.Status -eq "FAIL" }).Count
$skipCount = @($results | Where-Object { $_.Status -eq "SKIP" }).Count

Write-Host ("Summary: PASS={0} FAIL={1} SKIP={2}" -f $passCount, $failCount, $skipCount)

if ($failCount -gt 0) {
    exit 1
}

exit 0
