using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Configuration;

namespace SentinelOps.ServiceDefaults;

/// <summary>
/// Lightweight Upstash Redis REST API <c>/ping</c> probe over HTTPS port 443 (no raw TCP 6379 dependency).
/// </summary>
public sealed class UpstashRedisProbe(IHttpClientFactory httpClientFactory, IConfiguration configuration)
{
    public const string HttpClientName = "SentinelOps.UpstashRedis";

    public async Task<UpstashPingResult> PingAsync(CancellationToken cancellationToken = default)
    {
        var baseUrl = configuration["UPSTASH_REDIS_REST_URL"];
        var token = configuration["UPSTASH_REDIS_REST_TOKEN"];

        if (string.IsNullOrWhiteSpace(baseUrl) || string.IsNullOrWhiteSpace(token))
        {
            return new UpstashPingResult(
                Configured: false,
                Ok: false,
                StatusCode: null,
                LatencyMs: 0,
                Result: null,
                Error: "UPSTASH_REDIS_REST_URL or UPSTASH_REDIS_REST_TOKEN is not configured.");
        }

        if (!Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out var baseUri) ||
            baseUri.Scheme != Uri.UriSchemeHttps && baseUri.Scheme != Uri.UriSchemeHttp)
        {
            return new UpstashPingResult(
                Configured: true,
                Ok: false,
                StatusCode: null,
                LatencyMs: 0,
                Result: null,
                Error: "UPSTASH_REDIS_REST_URL is not a valid HTTP(S) URI.");
        }

        var pingUri = new Uri($"{baseUri.AbsoluteUri.TrimEnd('/')}/ping");
        using var request = new HttpRequestMessage(HttpMethod.Get, pingUri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Trim());

        var client = httpClientFactory.CreateClient(HttpClientName);
        var stopwatch = Stopwatch.StartNew();

        try
        {
            using var response = await client.SendAsync(request, cancellationToken);
            stopwatch.Stop();

            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            string? parsedResult = null;
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("result", out var resultProp))
                    {
                        parsedResult = resultProp.GetString() ?? resultProp.ToString();
                    }
                }
                catch (JsonException)
                {
                    parsedResult = body.Length > 64 ? body[..64] : body;
                }
            }

            return new UpstashPingResult(
                Configured: true,
                Ok: response.IsSuccessStatusCode,
                StatusCode: (int)response.StatusCode,
                LatencyMs: stopwatch.ElapsedMilliseconds,
                Result: parsedResult,
                Error: response.IsSuccessStatusCode ? null : $"Upstash returned HTTP {(int)response.StatusCode}.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            stopwatch.Stop();
            return new UpstashPingResult(
                Configured: true,
                Ok: false,
                StatusCode: null,
                LatencyMs: stopwatch.ElapsedMilliseconds,
                Result: null,
                Error: ex.Message.Replace(token.Trim(), "***", StringComparison.Ordinal));
        }
    }
}

public sealed record UpstashPingResult(
    bool Configured,
    bool Ok,
    int? StatusCode,
    long LatencyMs,
    string? Result,
    string? Error);
