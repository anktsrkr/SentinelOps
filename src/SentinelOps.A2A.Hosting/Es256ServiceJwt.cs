using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;

namespace SentinelOps.A2A.Hosting;

public sealed record ServiceJwtValidationOptions(
    string ExpectedIssuer,
    string ExpectedAudience,
    TimeSpan? ClockSkew = null);

public sealed record ServiceJwtValidationResult(
    bool Succeeded,
    ClaimsPrincipal? Principal,
    string? FailureReason)
{
    public static ServiceJwtValidationResult Fail(string reason) => new(false, null, reason);
    public static ServiceJwtValidationResult Success(ClaimsPrincipal principal) => new(true, principal, null);
}

/// <summary>
/// Issues and validates compact ES256 (JWS RFC 7515 / RFC 7518) inter-service JWTs strictly against
/// a pinned <see cref="Es256KeyRing"/>. Rejects unknown <c>kid</c>, non-ES256 algorithms, expired tokens,
/// and issuer/audience mismatches.
/// </summary>
public static class Es256ServiceJwt
{
    public static string IssueToken(
        Es256KeyRing keyRing,
        string issuer,
        string audience,
        string subject,
        TimeSpan lifetime,
        IReadOnlyDictionary<string, string>? extraClaims = null,
        DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(keyRing);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        if (string.IsNullOrWhiteSpace(keyRing.ActiveKeyId))
        {
            throw new InvalidOperationException("ActiveKeyId is required to issue a service JWT.");
        }

        var issuedAt = now ?? DateTimeOffset.UtcNow;
        var expiresAt = issuedAt.Add(lifetime);

        var header = new JsonObject
        {
            ["alg"] = "ES256",
            ["typ"] = "JWT",
            ["kid"] = keyRing.ActiveKeyId
        };

        var payload = new JsonObject
        {
            ["iss"] = issuer,
            ["aud"] = audience,
            ["sub"] = subject,
            ["iat"] = issuedAt.ToUnixTimeSeconds(),
            ["exp"] = expiresAt.ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N")
        };

        if (extraClaims is not null)
        {
            foreach (var (k, v) in extraClaims)
            {
                if (!payload.ContainsKey(k))
                {
                    payload[k] = v;
                }
            }
        }

        var headerB64 = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var payloadB64 = Base64Url.Encode(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var signingInput = Encoding.ASCII.GetBytes($"{headerB64}.{payloadB64}");

        var signature = keyRing.SigningKey.SignData(
            signingInput,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return $"{headerB64}.{payloadB64}.{Base64Url.Encode(signature)}";
    }

    public static ServiceJwtValidationResult ValidateToken(
        string? token,
        Es256KeyRing trustedKeys,
        ServiceJwtValidationOptions options,
        DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(trustedKeys);
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(token))
        {
            return ServiceJwtValidationResult.Fail("Missing bearer token.");
        }

        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return ServiceJwtValidationResult.Fail("Malformed JWT structure.");
        }

        if (!Base64Url.TryDecode(parts[0], out var headerBytes) ||
            !Base64Url.TryDecode(parts[1], out var payloadBytes) ||
            !Base64Url.TryDecode(parts[2], out var signatureBytes))
        {
            return ServiceJwtValidationResult.Fail("JWT segment is not valid base64url.");
        }

        JsonDocument headerDoc;
        JsonDocument payloadDoc;
        try
        {
            headerDoc = JsonDocument.Parse(headerBytes);
            payloadDoc = JsonDocument.Parse(payloadBytes);
        }
        catch (JsonException)
        {
            return ServiceJwtValidationResult.Fail("JWT header or payload is invalid JSON.");
        }

        using (headerDoc)
        using (payloadDoc)
        {
            var header = headerDoc.RootElement;
            if (!header.TryGetProperty("alg", out var algProp) ||
                !string.Equals(algProp.GetString(), "ES256", StringComparison.Ordinal))
            {
                return ServiceJwtValidationResult.Fail("Unsupported JWT algorithm; only ES256 is accepted.");
            }

            if (!header.TryGetProperty("kid", out var kidProp) || kidProp.ValueKind != JsonValueKind.String)
            {
                return ServiceJwtValidationResult.Fail("JWT header missing kid.");
            }

            var kid = kidProp.GetString();
            if (!trustedKeys.TryGetPublicKey(kid, out var publicKey))
            {
                return ServiceJwtValidationResult.Fail($"Unknown or untrusted kid '{kid}'.");
            }

            var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
            var sigValid = publicKey.VerifyData(
                signingInput,
                signatureBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

            if (!sigValid)
            {
                return ServiceJwtValidationResult.Fail("JWT signature verification failed.");
            }

            var payload = payloadDoc.RootElement;
            var iss = GetStringClaim(payload, "iss");
            var aud = GetStringClaim(payload, "aud");
            var sub = GetStringClaim(payload, "sub");

            if (!string.Equals(iss, options.ExpectedIssuer, StringComparison.Ordinal))
            {
                return ServiceJwtValidationResult.Fail("JWT issuer mismatch.");
            }

            if (!string.Equals(aud, options.ExpectedAudience, StringComparison.Ordinal))
            {
                return ServiceJwtValidationResult.Fail("JWT audience mismatch.");
            }

            if (string.IsNullOrWhiteSpace(sub))
            {
                return ServiceJwtValidationResult.Fail("JWT missing sub claim.");
            }

            if (!payload.TryGetProperty("exp", out var expProp) || !expProp.TryGetInt64(out var expUnix))
            {
                return ServiceJwtValidationResult.Fail("JWT missing valid exp claim.");
            }

            var skew = options.ClockSkew ?? TimeSpan.FromSeconds(30);
            var currentTime = now ?? DateTimeOffset.UtcNow;
            if (currentTime > DateTimeOffset.FromUnixTimeSeconds(expUnix).Add(skew))
            {
                return ServiceJwtValidationResult.Fail("JWT has expired.");
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, sub),
                new("sub", sub),
                new("iss", iss!),
                new("aud", aud!),
                new("kid", kid!)
            };

            foreach (var prop in payload.EnumerateObject())
            {
                if (prop.Name is "sub" or "iss" or "aud" or "exp" or "iat")
                {
                    continue;
                }
                if (prop.Value.ValueKind == JsonValueKind.String && prop.Value.GetString() is { } s)
                {
                    claims.Add(new Claim(prop.Name, s));
                }
            }

            var identity = new ClaimsIdentity(claims, authenticationType: "SentinelOpsEs256Jwt");
            return ServiceJwtValidationResult.Success(new ClaimsPrincipal(identity));
        }
    }

    private static string? GetStringClaim(JsonElement payload, string name) =>
        payload.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;
}

/// <summary>
/// ASP.NET Core middleware validating ES256 inter-service bearer JWTs on matching path prefixes.
/// Fails closed with HTTP 401 when missing or invalid.
/// </summary>
public sealed class Es256ServiceJwtMiddleware(
    RequestDelegate next,
    Es256KeyRing trustedKeys,
    ServiceJwtValidationOptions options,
    string pathPrefix = "/a2a")
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments(pathPrefix, StringComparison.OrdinalIgnoreCase))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        var authHeader = context.Request.Headers.Authorization.ToString();
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = "Missing ES256 Bearer token." }).ConfigureAwait(false);
            return;
        }

        var token = authHeader["Bearer ".Length..].Trim();
        var result = Es256ServiceJwt.ValidateToken(token, trustedKeys, options);
        if (!result.Succeeded || result.Principal is null)
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = result.FailureReason ?? "Unauthorized." }).ConfigureAwait(false);
            return;
        }

        context.User = result.Principal;
        await next(context).ConfigureAwait(false);
    }
}
