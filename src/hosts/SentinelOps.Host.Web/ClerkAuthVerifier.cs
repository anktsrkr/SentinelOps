using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SentinelOps.Host.Web;

public sealed record ClerkAuthResult(
    bool Succeeded,
    int StatusCode,
    string? UserId,
    string? ActorLabel,
    string? Error)
{
    public static ClerkAuthResult Ok(string userId, string actorLabel) => new(true, StatusCodes.Status200OK, userId, actorLabel, null);
    public static ClerkAuthResult Fail(int statusCode, string error) => new(false, statusCode, null, null, error);
}

/// <summary>
/// Validates Clerk RS256 session JWTs against the Clerk Frontend API JWKS endpoint
/// (or pinned <c>CLERK_JWKS_JSON</c>) and enforces the optional <c>CLERK_OPERATOR_USER_IDS</c> allow-list.
/// Fails closed with 503 when unconfigured, 401 when token missing/invalid, and 403 for unauthorized users.
/// </summary>
public sealed class ClerkAuthVerifier
{
    public const string HttpClientName = "clerk-jwks";

    private readonly WebHostOptions _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private Dictionary<string, RSAParameters> _cachedKeys = new(StringComparer.Ordinal);
    private DateTimeOffset _cacheExpiresAt = DateTimeOffset.MinValue;

    public ClerkAuthVerifier(WebHostOptions options, IHttpClientFactory httpClientFactory)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        _options = options;
        _httpClientFactory = httpClientFactory;

        if (!string.IsNullOrWhiteSpace(options.ClerkJwksJson))
        {
            _cachedKeys = ParseRsaJwks(options.ClerkJwksJson);
            _cacheExpiresAt = DateTimeOffset.MaxValue;
        }
    }

    public async Task<ClerkAuthResult> AuthorizeOperatorAsync(HttpRequest request, CancellationToken cancellationToken = default)
    {
        if (!_options.IsClerkConfigured)
        {
            return ClerkAuthResult.Fail(StatusCodes.Status503ServiceUnavailable, "Clerk authentication is not configured.");
        }

        var authHeader = request.Headers.Authorization.ToString();
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Missing Clerk Bearer token.");
        }

        var token = authHeader["Bearer ".Length..].Trim();
        var parts = token.Split('.');
        if (parts.Length != 3 ||
            !TryBase64UrlDecode(parts[0], out var headerBytes) ||
            !TryBase64UrlDecode(parts[1], out var payloadBytes) ||
            !TryBase64UrlDecode(parts[2], out var signatureBytes))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Malformed Clerk JWT.");
        }

        string? kid;
        string? alg;
        try
        {
            using var headerDoc = JsonDocument.Parse(headerBytes);
            alg = headerDoc.RootElement.TryGetProperty("alg", out var a) ? a.GetString() : null;
            kid = headerDoc.RootElement.TryGetProperty("kid", out var k) ? k.GetString() : null;
        }
        catch (JsonException)
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Invalid Clerk JWT header.");
        }

        if (!string.Equals(alg, "RS256", StringComparison.Ordinal) || string.IsNullOrWhiteSpace(kid))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Unsupported Clerk JWT algorithm or missing kid.");
        }

        var keys = await GetKeysAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
        if (!keys.TryGetValue(kid, out var rsaParams))
        {
            keys = await GetKeysAsync(forceRefresh: true, cancellationToken).ConfigureAwait(false);
            if (!keys.TryGetValue(kid, out rsaParams))
            {
                return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Unknown Clerk signing key.");
            }
        }

        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        using var rsa = RSA.Create();
        rsa.ImportParameters(rsaParams);
        if (!rsa.VerifyData(signingInput, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Invalid Clerk JWT signature.");
        }

        string? sub;
        string? iss;
        string? actorLabel;
        long expUnix;
        long? nbfUnix = null;
        try
        {
            using var payloadDoc = JsonDocument.Parse(payloadBytes);
            var root = payloadDoc.RootElement;
            sub = root.TryGetProperty("sub", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
            iss = root.TryGetProperty("iss", out var i) && i.ValueKind == JsonValueKind.String ? i.GetString() : null;
            var email = root.TryGetProperty("email", out var em) && em.ValueKind == JsonValueKind.String ? em.GetString() : null;
            actorLabel = string.IsNullOrWhiteSpace(email) ? sub : email;

            if (!root.TryGetProperty("exp", out var e) || !e.TryGetInt64(out expUnix))
            {
                return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Clerk JWT missing exp claim.");
            }
            if (root.TryGetProperty("nbf", out var n) && n.TryGetInt64(out var nbfVal))
            {
                nbfUnix = nbfVal;
            }
        }
        catch (JsonException)
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Invalid Clerk JWT payload.");
        }

        if (string.IsNullOrWhiteSpace(sub))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Clerk JWT missing sub claim.");
        }

        if (!string.IsNullOrWhiteSpace(_options.ClerkIssuer) &&
            !string.Equals(iss?.TrimEnd('/'), _options.ClerkIssuer.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Clerk JWT issuer mismatch.");
        }

        var now = DateTimeOffset.UtcNow;
        var skew = TimeSpan.FromSeconds(30);
        if (now > DateTimeOffset.FromUnixTimeSeconds(expUnix).Add(skew))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Clerk JWT has expired.");
        }

        if (nbfUnix.HasValue && now.Add(skew) < DateTimeOffset.FromUnixTimeSeconds(nbfUnix.Value))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status401Unauthorized, "Clerk JWT is not yet valid.");
        }

        if (_options.ClerkOperatorUserIds.Count > 0 && !_options.ClerkOperatorUserIds.Contains(sub))
        {
            return ClerkAuthResult.Fail(StatusCodes.Status403Forbidden, "Signed-in user is not authorized as a SentinelOps operator.");
        }

        return ClerkAuthResult.Ok(sub, actorLabel ?? sub);
    }

    private async Task<Dictionary<string, RSAParameters>> GetKeysAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(_options.ClerkJwksJson))
        {
            return _cachedKeys;
        }

        if (!forceRefresh && DateTimeOffset.UtcNow < _cacheExpiresAt && _cachedKeys.Count > 0)
        {
            return _cachedKeys;
        }

        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!forceRefresh && DateTimeOffset.UtcNow < _cacheExpiresAt && _cachedKeys.Count > 0)
            {
                return _cachedKeys;
            }

            if (string.IsNullOrWhiteSpace(_options.ClerkIssuer))
            {
                return _cachedKeys;
            }

            var client = _httpClientFactory.CreateClient(HttpClientName);
            var url = $"{_options.ClerkIssuer.TrimEnd('/')}/.well-known/jwks.json";
            var json = await client.GetStringAsync(url, cancellationToken).ConfigureAwait(false);
            _cachedKeys = ParseRsaJwks(json);
            _cacheExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10);
            return _cachedKeys;
        }
        catch
        {
            return _cachedKeys;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    public static Dictionary<string, RSAParameters> ParseRsaJwks(string jwksJson)
    {
        var result = new Dictionary<string, RSAParameters>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(jwksJson);
        if (!doc.RootElement.TryGetProperty("keys", out var keysProp) || keysProp.ValueKind != JsonValueKind.Array)
        {
            return result;
        }

        foreach (var jwk in keysProp.EnumerateArray())
        {
            var kty = jwk.TryGetProperty("kty", out var k) ? k.GetString() : null;
            var kid = jwk.TryGetProperty("kid", out var id) ? id.GetString() : null;
            var nStr = jwk.TryGetProperty("n", out var n) ? n.GetString() : null;
            var eStr = jwk.TryGetProperty("e", out var e) ? e.GetString() : null;

            if (!string.Equals(kty, "RSA", StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(kid) ||
                string.IsNullOrWhiteSpace(nStr) ||
                string.IsNullOrWhiteSpace(eStr))
            {
                continue;
            }

            if (TryBase64UrlDecode(nStr, out var modulus) && TryBase64UrlDecode(eStr, out var exponent))
            {
                result[kid] = new RSAParameters { Modulus = modulus, Exponent = exponent };
            }
        }

        return result;
    }

    private static bool TryBase64UrlDecode(string input, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(input) || input.Length % 4 == 1)
        {
            return false;
        }

        try
        {
            var padded = input.Replace('-', '+').Replace('_', '/') + new string('=', (4 - input.Length % 4) % 4);
            bytes = Convert.FromBase64String(padded);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
