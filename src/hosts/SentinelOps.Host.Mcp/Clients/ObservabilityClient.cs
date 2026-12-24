using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;

namespace SentinelOps.Host.Mcp.Clients;

public sealed class ObservabilityClient
{
    public const string HttpClientName = "mcp-observability";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly McpHostOptions _options;
    private readonly SemaphoreSlim _dsLock = new(1, 1);
    private Dictionary<string, string>? _cachedDatasourceUids;
    private DateTimeOffset _cacheExpiresAt = DateTimeOffset.MinValue;

    public ObservabilityClient(IHttpClientFactory httpClientFactory, McpHostOptions options)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
    }

    public async Task<CallToolResult> QueryPrometheusAsync(
        string query,
        string? start = null,
        string? end = null,
        string? step = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return McpToolHelpers.ErrorResult("PromQL query is required.");
        }

        if (string.IsNullOrWhiteSpace(_options.GrafanaApiToken))
        {
            return McpToolHelpers.ErrorResult("GRAFANA_API_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        var uid = await ResolveDatasourceUidAsync("prometheus", _options.GrafanaPrometheusUid, cancellationToken).ConfigureAwait(false);
        if (uid is null)
        {
            return McpToolHelpers.ErrorResult("Could not discover a Prometheus/Mimir datasource UID in Grafana.", statusCode: 502, code: "datasource_not_found");
        }

        var isRange = !string.IsNullOrWhiteSpace(start) && !string.IsNullOrWhiteSpace(end);
        var path = isRange
            ? $"/api/datasources/proxy/uid/{Uri.EscapeDataString(uid)}/api/v1/query_range?query={Uri.EscapeDataString(query)}&start={Uri.EscapeDataString(start!)}&end={Uri.EscapeDataString(end!)}&step={Uri.EscapeDataString(string.IsNullOrWhiteSpace(step) ? "60s" : step!)}"
            : $"/api/datasources/proxy/uid/{Uri.EscapeDataString(uid)}/api/v1/query?query={Uri.EscapeDataString(query)}";

        return await SendGrafanaGetAsync("prometheus", path, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> QueryLokiAsync(
        string selectorOrQuery,
        string? start = null,
        string? end = null,
        int limit = 50,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(selectorOrQuery))
        {
            return McpToolHelpers.ErrorResult("LogQL query is required.");
        }

        if (string.IsNullOrWhiteSpace(_options.GrafanaApiToken))
        {
            return McpToolHelpers.ErrorResult("GRAFANA_API_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        var uid = await ResolveDatasourceUidAsync("loki", _options.GrafanaLokiUid, cancellationToken).ConfigureAwait(false);
        if (uid is null)
        {
            return McpToolHelpers.ErrorResult("Could not discover a Loki datasource UID in Grafana.", statusCode: 502, code: "datasource_not_found");
        }

        var boundedLimit = Math.Clamp(limit, 1, 200);
        var now = DateTimeOffset.UtcNow;
        var effectiveEnd = string.IsNullOrWhiteSpace(end) ? ToUnixNanos(now) : end.Trim();
        var effectiveStart = string.IsNullOrWhiteSpace(start) ? ToUnixNanos(now.AddHours(-1)) : start.Trim();

        var path =
            $"/api/datasources/proxy/uid/{Uri.EscapeDataString(uid)}/loki/api/v1/query_range" +
            $"?query={Uri.EscapeDataString(selectorOrQuery)}&start={Uri.EscapeDataString(effectiveStart)}&end={Uri.EscapeDataString(effectiveEnd)}&limit={boundedLimit}&direction=backward";

        return await SendGrafanaGetAsync("loki", path, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> QueryTempoAsync(
        string? traceId = null,
        string? traceql = null,
        int limit = 20,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(traceId) && string.IsNullOrWhiteSpace(traceql))
        {
            return McpToolHelpers.ErrorResult("Either traceId or traceql is required.");
        }

        if (string.IsNullOrWhiteSpace(_options.GrafanaApiToken))
        {
            return McpToolHelpers.ErrorResult("GRAFANA_API_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        var uid = await ResolveDatasourceUidAsync("tempo", _options.GrafanaTempoUid, cancellationToken).ConfigureAwait(false);
        if (uid is null)
        {
            return McpToolHelpers.ErrorResult("Could not discover a Tempo datasource UID in Grafana.", statusCode: 502, code: "datasource_not_found");
        }

        string path;
        if (!string.IsNullOrWhiteSpace(traceId))
        {
            var cleanedTraceId = traceId.Trim();
            if (!cleanedTraceId.All(Uri.IsHexDigit) || cleanedTraceId.Length is < 8 or > 64)
            {
                return McpToolHelpers.ErrorResult("Invalid traceId format; expected hex string.");
            }
            path = $"/api/datasources/proxy/uid/{Uri.EscapeDataString(uid)}/api/traces/{Uri.EscapeDataString(cleanedTraceId)}";
        }
        else
        {
            var boundedLimit = Math.Clamp(limit, 1, 50);
            path = $"/api/datasources/proxy/uid/{Uri.EscapeDataString(uid)}/api/search?q={Uri.EscapeDataString(traceql!)}&limit={boundedLimit}";
        }

        return await SendGrafanaGetAsync("tempo", path, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CallToolResult> ListRecentDeploysAsync(int limit = 20, CancellationToken cancellationToken = default)
    {
        var boundedLimit = Math.Clamp(limit, 1, 50);
        var url = $"{_options.CheckoutBaseUrl}/api/deployments?limit={boundedLimit}";

        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Checkout deployments API failed: {body}", (int)statusCode, "downstream_error");
            }

            return McpToolHelpers.SuccessJson(new
            {
                source = "checkout",
                statusCode = (int)statusCode,
                deployments = TryParseJsonNode(body) ?? JsonValue.Create(body)
            }, _options.MaxResponseBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to reach checkout deployments API: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    public async Task<CallToolResult> CreateAnnotationAsync(
        string text,
        IReadOnlyList<string>? tags = null,
        long? timeEpochMs = null,
        string? idempotencyKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return McpToolHelpers.ErrorResult("Annotation text is required.");
        }

        if (string.IsNullOrWhiteSpace(_options.GrafanaApiToken))
        {
            return McpToolHelpers.ErrorResult("GRAFANA_API_TOKEN is not configured.", statusCode: 503, code: "unconfigured");
        }

        var safeText = McpToolHelpers.ScrubAndTruncate(text, 2000);
        var idemKey = McpToolHelpers.SanitizeIdempotencyKey(idempotencyKey, "ann");
        var payload = new JsonObject
        {
            ["text"] = safeText,
            ["time"] = timeEpochMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ["tags"] = new JsonArray((tags ?? ["sentinelops", "incident"]).Select(t => JsonValue.Create(t)).ToArray())
        };

        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_options.GrafanaUrl}/api/annotations");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.GrafanaApiToken);
            req.Headers.TryAddWithoutValidation("X-Idempotency-Key", idemKey);
            req.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");

            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Grafana annotation API failed: {body}", (int)statusCode, "downstream_error");
            }

            return McpToolHelpers.SuccessJson(new
            {
                source = "grafana-annotations",
                idempotencyKey = idemKey,
                statusCode = (int)statusCode,
                result = TryParseJsonNode(body) ?? JsonValue.Create(body)
            }, _options.MaxResponseBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to reach Grafana annotations API: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private async Task<CallToolResult> SendGrafanaGetAsync(string source, string relativePath, CancellationToken cancellationToken)
    {
        var url = $"{_options.GrafanaUrl}{relativePath}";
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.GrafanaApiToken);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var (ok, statusCode, body) = await McpToolHelpers.ReadBoundedAsync(resp, _options.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            if (!ok)
            {
                return McpToolHelpers.ErrorResult($"Grafana {source} query failed: {body}", (int)statusCode, "downstream_error");
            }

            return McpToolHelpers.SuccessJson(new
            {
                source,
                statusCode = (int)statusCode,
                data = TryParseJsonNode(body) ?? JsonValue.Create(body)
            }, _options.MaxResponseBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return McpToolHelpers.ErrorResult($"Failed to query Grafana {source}: {ex.GetType().Name}", statusCode: 502, code: "network_error");
        }
    }

    private async Task<string?> ResolveDatasourceUidAsync(string type, string? configuredUid, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(configuredUid))
        {
            return configuredUid;
        }

        if (_cachedDatasourceUids is not null && DateTimeOffset.UtcNow < _cacheExpiresAt &&
            _cachedDatasourceUids.TryGetValue(type, out var cached))
        {
            return cached;
        }

        await _dsLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_cachedDatasourceUids is not null && DateTimeOffset.UtcNow < _cacheExpiresAt &&
                _cachedDatasourceUids.TryGetValue(type, out cached))
            {
                return cached;
            }

            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{_options.GrafanaUrl}/api/datasources");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.GrafanaApiToken);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            var (_, _, body) = await McpToolHelpers.ReadBoundedAsync(resp, 65_536, cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var dsType = item.TryGetProperty("type", out var t) ? t.GetString() : null;
                var uid = item.TryGetProperty("uid", out var u) ? u.GetString() : null;
                var name = item.TryGetProperty("name", out var n) ? n.GetString() : null;
                if (string.IsNullOrWhiteSpace(dsType) || string.IsNullOrWhiteSpace(uid))
                {
                    continue;
                }

                if (string.Equals(dsType, "prometheus", StringComparison.OrdinalIgnoreCase) &&
                    (!map.ContainsKey("prometheus") || (name?.Contains("prom", StringComparison.OrdinalIgnoreCase) ?? false)))
                {
                    map["prometheus"] = uid;
                }
                else if (string.Equals(dsType, "loki", StringComparison.OrdinalIgnoreCase) && !map.ContainsKey("loki"))
                {
                    map["loki"] = uid;
                }
                else if (string.Equals(dsType, "tempo", StringComparison.OrdinalIgnoreCase) && !map.ContainsKey("tempo"))
                {
                    map["tempo"] = uid;
                }
            }

            _cachedDatasourceUids = map;
            _cacheExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5);
            return map.GetValueOrDefault(type);
        }
        catch
        {
            return null;
        }
        finally
        {
            _dsLock.Release();
        }
    }

    private static string ToUnixNanos(DateTimeOffset dt) => (dt.ToUnixTimeMilliseconds() * 1_000_000L).ToString();

    private static JsonNode? TryParseJsonNode(string raw)
    {
        try
        {
            return JsonNode.Parse(raw);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
