using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Mcp;

public sealed class McpAuthState : IDisposable
{
    public Es256KeyRing? TrustedKeyRing { get; }
    public Es256KeyRing? SigningKeyRing { get; }
    public ServiceJwtValidationOptions? ValidationOptions { get; }
    public string OutboundIssuer { get; }
    public string CheckoutAudience { get; }
    public string? ConfigurationError { get; }
    public string? OutboundSigningError { get; }

    public bool IsInboundConfigured => TrustedKeyRing is not null && ValidationOptions is not null;
    public bool IsOutboundSigningConfigured => SigningKeyRing is not null && !string.IsNullOrWhiteSpace(SigningKeyRing.ActiveKeyId);

    public McpAuthState(McpHostOptions options, ILogger<McpAuthState>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        OutboundIssuer = options.OutboundIssuer;
        CheckoutAudience = options.CheckoutAudience;

        if (options.IsInboundAuthConfigured)
        {
            try
            {
                TrustedKeyRing = options.BuildTrustedKeyRing();
                ValidationOptions = new ServiceJwtValidationOptions(
                    ExpectedIssuer: options.ExpectedIssuer,
                    ExpectedAudience: options.ExpectedAudience);
            }
            catch (Exception ex)
            {
                ConfigurationError = $"Invalid SENTINELOPS_JWKS_JSON: {ex.GetType().Name}";
                logger?.LogError("Failed to load SENTINELOPS_JWKS_JSON ({ErrorType}).", ex.GetType().Name);
            }
        }

        if (options.IsOutboundSigningConfigured)
        {
            try
            {
                SigningKeyRing = options.BuildSigningKeyRing();
            }
            catch (Exception ex)
            {
                var pem = options.PrivateKeyPem ?? string.Empty;
                OutboundSigningError = $"{ex.GetType().Name}:0x{ex.HResult:X8}";
                logger?.LogError(
                    "Failed to load outbound ES256 signing key ({ErrorType}, hresult=0x{HResult:X8}, msg={ErrorMessage}, pemLen={PemLen}, hasCr={HasCr}, hasLf={HasLf}).",
                    ex.GetType().Name,
                    ex.HResult,
                    ex.Message,
                    pem.Length,
                    pem.Contains('\r'),
                    pem.Contains('\n'));
            }
        }
    }

    public string? MintCheckoutBearerToken(string subject = "mcp-runtime-ops", TimeSpan? lifetime = null)
    {
        if (!IsOutboundSigningConfigured)
        {
            return null;
        }

        return Es256ServiceJwt.IssueToken(
            SigningKeyRing!,
            issuer: OutboundIssuer,
            audience: CheckoutAudience,
            subject: subject,
            lifetime: lifetime ?? TimeSpan.FromMinutes(2));
    }

    public void Dispose()
    {
        TrustedKeyRing?.Dispose();
        SigningKeyRing?.Dispose();
    }
}

/// <summary>
/// Fail-closed ES256 authentication middleware for <c>/mcp/*</c> routes.
/// Returns 503 when <c>SENTINELOPS_JWKS_JSON</c> is unconfigured/invalid,
/// and 401 when the bearer JWT is missing or invalid.
/// </summary>
public sealed class McpEs256AuthMiddleware(RequestDelegate next, McpAuthState authState)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/mcp", StringComparison.OrdinalIgnoreCase))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!authState.IsInboundConfigured)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(new
            {
                error = authState.ConfigurationError ?? "MCP authentication is not configured. Set SENTINELOPS_JWKS_JSON."
            }).ConfigureAwait(false);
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
        var result = Es256ServiceJwt.ValidateToken(token, authState.TrustedKeyRing!, authState.ValidationOptions!);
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
