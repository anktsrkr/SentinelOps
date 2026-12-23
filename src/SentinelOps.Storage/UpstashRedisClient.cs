using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace SentinelOps.Storage;

public sealed record UpstashRedisOptions(string RestUrl, string RestToken);

/// <summary>
/// Upstash Redis REST API client over HTTPS port 443.
/// Avoids raw TCP 6379 / <c>StackExchange.Redis</c> so shared hosting (MonsterASP.NET IIS) stays reliable.
/// </summary>
public sealed class UpstashRedisClient
{
    private readonly HttpClient _httpClient;
    private readonly Uri _baseUri;
    private readonly string _token;

    public UpstashRedisClient(HttpClient httpClient, UpstashRedisOptions options)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.RestUrl);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.RestToken);

        if (!Uri.TryCreate(options.RestUrl.Trim().TrimEnd('/'), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new ArgumentException("UPSTASH_REDIS_REST_URL must be a valid HTTP(S) URI.", nameof(options));
        }

        _httpClient = httpClient;
        _baseUri = uri;
        _token = options.RestToken.Trim();
    }

    /// <summary>
    /// Executes a single Redis command array via Upstash's JSON POST endpoint (never places secrets in query URLs).
    /// </summary>
    public async Task<JsonElement> ExecuteCommandAsync(object[] command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (command.Length == 0)
        {
            throw new ArgumentException("Redis command cannot be empty.", nameof(command));
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, _baseUri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        request.Content = new StringContent(JsonSerializer.Serialize(command), Encoding.UTF8, "application/json");

        using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            var sanitized = body.Replace(_token, "***", StringComparison.Ordinal);
            throw new HttpRequestException(
                $"Upstash REST returned HTTP {(int)response.StatusCode}: {sanitized}",
                null,
                response.StatusCode);
        }

        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("error", out var errorProp) && errorProp.ValueKind != JsonValueKind.Null)
        {
            throw new InvalidOperationException($"Upstash command failed: {errorProp.GetString()}");
        }

        return doc.RootElement.TryGetProperty("result", out var resultProp)
            ? resultProp.Clone()
            : default;
    }

    public async Task<bool> SetIfNotExistsAsync(string key, string value, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        var ttlSeconds = Math.Max(1, (int)Math.Ceiling(ttl.TotalSeconds));
        var result = await ExecuteCommandAsync(["SET", key, value, "NX", "EX", ttlSeconds], cancellationToken)
            .ConfigureAwait(false);
        return result.ValueKind == JsonValueKind.String &&
               string.Equals(result.GetString(), "OK", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<long> IncrementByAsync(string key, long delta, TimeSpan? ttlIfNew = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        var result = await ExecuteCommandAsync(["INCRBY", key, delta], cancellationToken).ConfigureAwait(false);
        var value = result.ValueKind == JsonValueKind.Number
            ? result.GetInt64()
            : long.Parse(result.GetString() ?? "0", System.Globalization.CultureInfo.InvariantCulture);

        if (ttlIfNew is { } ttl && value == delta)
        {
            var ttlSeconds = Math.Max(1, (int)Math.Ceiling(ttl.TotalSeconds));
            await ExecuteCommandAsync(["EXPIRE", key, ttlSeconds], cancellationToken).ConfigureAwait(false);
        }

        return value;
    }

    public async Task<bool> EvalBooleanAsync(string luaScript, string[] keys, string[] args, CancellationToken cancellationToken = default)
    {
        var command = new object[3 + keys.Length + args.Length];
        command[0] = "EVAL";
        command[1] = luaScript;
        command[2] = keys.Length;
        for (var i = 0; i < keys.Length; i++)
        {
            command[3 + i] = keys[i];
        }
        for (var i = 0; i < args.Length; i++)
        {
            command[3 + keys.Length + i] = args[i];
        }

        var result = await ExecuteCommandAsync(command, cancellationToken).ConfigureAwait(false);
        return result.ValueKind == JsonValueKind.Number
            ? result.GetInt64() == 1
            : string.Equals(result.ToString(), "1", StringComparison.Ordinal);
    }
}

public sealed class UpstashDedupeStore(UpstashRedisClient client, string keyPrefix = "sentinelops:dedupe:")
{
    /// <summary>Returns <c>true</c> if this fingerprint is new and claimed; <c>false</c> if duplicate.</summary>
    public Task<bool> TryClaimAsync(string fingerprint, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        return client.SetIfNotExistsAsync($"{keyPrefix}{fingerprint}", DateTimeOffset.UtcNow.ToString("O"), ttl, cancellationToken);
    }
}

public sealed class UpstashIncidentLockHandle(string key, string token, UpstashDistributedLock owner) : IAsyncDisposable
{
    private int _disposed;

    public string Key { get; } = key;
    public string Token { get; } = token;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await owner.ReleaseAsync(Key, Token, CancellationToken.None).ConfigureAwait(false);
        }
    }
}

public sealed class UpstashDistributedLock(UpstashRedisClient client, string keyPrefix = "sentinelops:lock:")
{
    private const string ReleaseIfOwnerScript =
        "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end";

    public async Task<UpstashIncidentLockHandle?> TryAcquireAsync(
        string resourceId,
        TimeSpan leaseDuration,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceId);
        var key = $"{keyPrefix}{resourceId}";
        var token = Guid.NewGuid().ToString("N");

        var acquired = await client.SetIfNotExistsAsync(key, token, leaseDuration, cancellationToken).ConfigureAwait(false);
        return acquired ? new UpstashIncidentLockHandle(key, token, this) : null;
    }

    public Task<bool> ReleaseAsync(string fullKey, string token, CancellationToken cancellationToken = default) =>
        client.EvalBooleanAsync(ReleaseIfOwnerScript, [fullKey], [token], cancellationToken);
}

public sealed record TokenBudgetResult(bool Allowed, long TotalUsed, long Cap);

public sealed class UpstashTokenBudgetStore(UpstashRedisClient client, string keyPrefix = "sentinelops:budget:")
{
    private static readonly TimeSpan DefaultTtl = TimeSpan.FromHours(24);

    public async Task<TokenBudgetResult> ConsumeAsync(
        string incidentId,
        int tokens,
        long cap,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(incidentId);
        ArgumentOutOfRangeException.ThrowIfNegative(tokens);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(cap);

        var key = $"{keyPrefix}{incidentId}";
        var total = await client.IncrementByAsync(key, tokens, DefaultTtl, cancellationToken).ConfigureAwait(false);
        return new TokenBudgetResult(Allowed: total <= cap, TotalUsed: total, Cap: cap);
    }
}
