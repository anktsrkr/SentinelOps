using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Checkout;

public sealed class CheckoutOpsAuthOptions
{
    private const string DefaultIssuers = "sentinelops-mcp,sentinelops-web";

    public Es256KeyRing? TrustedKeyRing { get; }
    public ServiceJwtValidationOptions? JwtValidation { get; }
    public IReadOnlyList<ServiceJwtValidationOptions> JwtValidationOptionsList { get; } = [];
    public byte[]? OpsKeyHash { get; }

    public bool IsConfigured => TrustedKeyRing is not null || OpsKeyHash is not null;

    public CheckoutOpsAuthOptions(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var jwksJson = configuration["SENTINELOPS_JWKS_JSON"];
        if (!string.IsNullOrWhiteSpace(jwksJson))
        {
            TrustedKeyRing = Es256KeyRing.FromPinnedJwks(jwksJson);
            var rawIssuers = configuration["CHECKOUT_JWT_ISSUER"];
            var effectiveIssuers = string.IsNullOrWhiteSpace(rawIssuers) ? DefaultIssuers : rawIssuers;
            var audience = configuration["CHECKOUT_JWT_AUDIENCE"];
            var expectedAudience = string.IsNullOrWhiteSpace(audience) ? CheckoutReleases.ServiceName : audience.Trim();

            var issuers = effectiveIssuers
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            if (issuers.Length == 0)
            {
                issuers = DefaultIssuers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            }

            JwtValidationOptionsList = issuers
                .Select(issuer => new ServiceJwtValidationOptions(
                    ExpectedIssuer: issuer,
                    ExpectedAudience: expectedAudience))
                .ToArray();
            JwtValidation = JwtValidationOptionsList[0];
        }

        var opsKey = configuration["CHECKOUT_OPS_KEY"];
        if (!string.IsNullOrWhiteSpace(opsKey))
        {
            OpsKeyHash = SHA256.HashData(Encoding.UTF8.GetBytes(opsKey.Trim()));
        }
    }

    public static bool ConstantTimeKeyMatch(string candidate, byte[] expectedSha256)
    {
        var candidateHash = SHA256.HashData(Encoding.UTF8.GetBytes(candidate));
        return CryptographicOperations.FixedTimeEquals(candidateHash, expectedSha256);
    }
}

/// <summary>
/// Fail-closed authorization middleware for mutating <c>/ops/*</c> endpoints.
/// Accepts ES256 service JWTs when <c>SENTINELOPS_JWKS_JSON</c> is configured, or constant-time
/// bearer matching when <c>CHECKOUT_OPS_KEY</c> is configured. Returns 503 if unconfigured.
/// </summary>
public sealed class CheckoutOpsAuthMiddleware(RequestDelegate next, CheckoutOpsAuthOptions options)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/ops", StringComparison.OrdinalIgnoreCase))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!options.IsConfigured)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(new
            {
                error = "Ops authentication is not configured. Set SENTINELOPS_JWKS_JSON or CHECKOUT_OPS_KEY."
            }).ConfigureAwait(false);
            return;
        }

        var authHeader = context.Request.Headers.Authorization.ToString();
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = "Missing Bearer token for /ops endpoint." }).ConfigureAwait(false);
            return;
        }

        var token = authHeader["Bearer ".Length..].Trim();
        if (string.IsNullOrEmpty(token))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = "Empty Bearer token." }).ConfigureAwait(false);
            return;
        }

        var looksLikeJwt = token.Count(c => c == '.') == 2;
        if (options.TrustedKeyRing is not null && options.JwtValidationOptionsList.Count > 0 && (looksLikeJwt || options.OpsKeyHash is null))
        {
            string? lastFailure = null;
            foreach (var validationOptions in options.JwtValidationOptionsList)
            {
                var result = Es256ServiceJwt.ValidateToken(token, options.TrustedKeyRing, validationOptions);
                if (result.Succeeded && result.Principal is not null)
                {
                    context.User = result.Principal;
                    await next(context).ConfigureAwait(false);
                    return;
                }

                lastFailure = result.FailureReason ?? lastFailure;
            }

            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = lastFailure ?? "Invalid ES256 service JWT." }).ConfigureAwait(false);
            return;
        }

        if (options.OpsKeyHash is not null && CheckoutOpsAuthOptions.ConstantTimeKeyMatch(token, options.OpsKeyHash))
        {
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "checkout-ops-key")], "CheckoutOpsKey");
            context.User = new ClaimsPrincipal(identity);
            await next(context).ConfigureAwait(false);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "Invalid ops credentials." }).ConfigureAwait(false);
    }
}
