using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;

namespace SentinelOps.Host.Mcp.Clients;

public sealed class RuntimeOpsClient
{
    public const string HttpClientName = "mcp-runtime-ops";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly McpHostOptions _options;
    private readonly McpAuthState _authState;
    private readonly ObservabilityClient _observabilityClient;
    private readonly ConcurrentDictionary<string, string> _retryBudgets = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _cachePolicies = new(StringComparer.OrdinalIgnoreCase);

    public RuntimeOpsClient(
        IHttpClientFactory httpClientFactory,
        McpHostOptions options,
        McpAuthState authState,
        ObservabilityClient observabilityClient)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
        _authState = authState;
        _observabilityClient = observabilityClient;
    }

    public Task<CallToolResult> GetServiceHealthAsync(CancellationToken cancellationToken = default) =>
        SendCheckoutGetAsync("/api/checkout/status", cancellationToken);

    public Task<CallToolResult> ListFeatureFlagsAsync(CancellationToken cancellationToken = default) =>
        SendCheckoutGetAsync("/api/flags", cancellationToken);

    public Task<CallToolResult> UpdateRetryBudgetAsync(
        string service,
        int maxRetries,
        int backoffMs,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(service))
        {
            return Task.FromResult(McpToolHelpers.ErrorResult("service is required."));
        }

        var key = service.Trim();
        var clampedRetries = Math.Clamp(maxRetries, 0, 10);
        var clampedBackoff = Math.Clamp(backoffMs, 50, 10_000);
        var idemKey = McpToolHelpers.SanitizeIdempotencyKey(idempotencyKey, "retry");
        var nextPolicy = $"maxRetries={clampedRetries};backoffMs={clampedBackoff}";
        var previous = _retryBudgets.GetOrAdd(key, "maxRetries=3;backoffMs=250");
        _retryBudgets[key] = nextPolicy;

        return Task.FromResult(McpToolHelpers.SuccessJson(new
        {
            status = "updated",
            service = key,
            mode = "runtime-policy",
            idempotencyKey = idemKey,
            previousPolicy = previous,
            appliedPolicy = new { maxRetries = clampedRetries, backoffMs = clampedBackoff },
            updatedAtUtc = DateTimeOffset.UtcNow
        }, _options.MaxResponseBytes));
    }

    public Task<CallToolResult> PatchCachePolicyAsync(
        string service,
        int ttlSeconds,
        bool staleWhileRevalidate = true,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(service))
        {
            return Task.FromResult(McpToolHelpers.ErrorResult("service is required."));
        }

        var key = service.Trim();
        var clampedTtl = Math.Clamp(ttlSeconds, 5, 3600);
        var idemKey = McpToolHelpers.SanitizeIdempotencyKey(idempotencyKey, "cache");
        var nextPolicy = $"ttlSeconds={clampedTtl};swr={staleWhileRevalidate}";
        var previous = _cachePolicies.GetOrAdd(key, "ttlSeconds=60;swr=true");
        _cachePolicies[key] = nextPolicy;

        return Task.FromResult(McpToolHelpers.SuccessJson(new
        {
            status = "patched",
            service = key,
            mode = "runtime-policy",
            idempotencyKey = idemKey,
            previousPolicy = previous,
            appliedPolicy = new { ttlSeconds = clampedTtl, staleWhileRevalidate },
            updatedAtUtc = DateTimeOffset.UtcNow
        }, _options.MaxResponseBytes));
    }

    public Task<CallToolResult> CreateGrafanaAnnotationAsync(
        string text,
        IReadOnlyList<string>? tags = null,
        long? timeEpochMs = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        _observabilityClient.CreateAnnotationAsync(text, tags, timeEpochMs, idempotencyKey, cancellationToken);

    public Task<CallToolResult> RollbackReleaseAsync(
        string targetVersion,
        string? reason = null,
        string? deployedBy = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        var payload = new JsonObject
        {
            ["targetVersion"] = string.IsNullOrWhiteSpace(targetVersion) ? "v2.3.7" : targetVersion.Trim(),
            ["reason"] = reason ?? "SentinelOps Tier 2 approved rollback",
            ["deployedBy"] = string.IsNullOrWhiteSpace(deployedBy) ? "mcp-runtime-ops" : deployedBy.Trim()
        };
        return SendCheckoutOpsPostAsync("/ops/deployments/rollback", payload, idempotencyKey, "rollback", cancellationToken);
    }

    public Task<CallToolResult> DeployReleaseAsync(
        string releaseVersion,
        string? commitSha = null,
        string? notes = null,
        string? deployedBy = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(releaseVersion))
        {
            return Task.FromResult(McpToolHelpers.ErrorResult("releaseVersion is required."));
        }

        var payload = new JsonObject
        {
            ["releaseVersion"] = releaseVersion.Trim(),
            ["commitSha"] = commitSha,
            ["notes"] = notes ?? $"Deploy {releaseVersion.Trim()} via mcp-runtime-ops",
            ["deployedBy"] = string.IsNullOrWhiteSpace(deployedBy) ? "mcp-runtime-ops" : deployedBy.Trim()
        };
        return SendCheckoutOpsPostAsync("/ops/deployments/deploy", payload, idempotencyKey, "deploy", cancellationToken);
    }

    public Task<CallToolResult> SetFeatureFlagAsync(
        string flagKey,
        bool enabled,
        int rolloutPct = 100,
        string? updatedBy = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(flagKey))
        {
            return Task.FromResult(McpToolHelpers.ErrorResult("flagKey is required."));
        }

        var payload = new JsonObject
        {
            ["flagKey"] = flagKey.Trim(),
            ["enabled"] = enabled,
            ["rolloutPct"] = Math.Clamp(rolloutPct, 0, 100),
            ["updatedBy"] = string.IsNullOrWhiteSpace(updatedBy) ? "mcp-runtime-ops" : updatedBy.Trim()
        };
        return SendCheckoutOpsPostAsync("/ops/flags", payload, idempotencyKey, "flag", cancellationToken);
    }

    public Task<CallToolResult> RestartServicePoolAsync(
        string? reason = null,
        string? requestedBy = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        var payload = new JsonObject
        {
            ["reason"] = reason ?? "SentinelOps Tier 2 approved pool recycle",
            ["requestedBy"] = string.IsNullOrWhiteSpace(requestedBy) ? "mcp-runtime-ops" : requestedBy.Trim()
        };
        return SendCheckoutOpsPostAsync("/ops/pool/recycle", payload, idempotencyKey, "recycle", cancellationToken);
    }

    private async Task<CallToolResult> SendCheckoutGetAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{_options.CheckoutBaseUrl}{path}");
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Checkout GET {path} failed: {body}", (int)statusCode, "downstream_error");
            }

            return new CallToolResult
            {
                IsError = false,
                Content = [new TextContentBlock { Text = body }]
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to reach checkout host: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private async Task<CallToolResult> SendCheckoutOpsPostAsync(
        string path,
        JsonObject payload,
        string? idempotencyKey,
        string idemPrefix,
        CancellationToken cancellationToken)
    {
        var jwt = _authState.MintCheckoutBearerToken("mcp-runtime-ops");
        if (string.IsNullOrWhiteSpace(jwt))
        {
            return McpToolHelpers.ErrorResult(
                "Outbound ES256 signing key is not configured. Set SENTINELOPS_JWT_PRIVATE_KEY_PEM and SENTINELOPS_JWT_KEY_ID.",
                statusCode: 503,
                code: "signing_unconfigured");
        }

        var idemKey = McpToolHelpers.SanitizeIdempotencyKey(idempotencyKey, idemPrefix);
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_options.CheckoutBaseUrl}{path}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
            req.Headers.TryAddWithoutValidation("X-Idempotency-Key", idemKey);
            req.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");

            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Checkout POST {path} failed: {body}", (int)statusCode, "downstream_error");
            }

            return McpToolHelpers.SuccessJson(new
            {
                statusCode = (int)statusCode,
                idempotencyKey = idemKey,
                result = TryParseJsonNode(body) ?? JsonValue.Create(body)
            }, _options.MaxResponseBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to invoke checkout ops endpoint {path}: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private static JsonNode? TryParseJsonNode(string raw)
    {
        try { return JsonNode.Parse(raw); } catch { return null; }
    }
}
