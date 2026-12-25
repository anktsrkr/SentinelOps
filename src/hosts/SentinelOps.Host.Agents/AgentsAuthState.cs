using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Agents;

public sealed class AgentsAuthState : IDisposable
{
    public Es256KeyRing? TrustedKeyRing { get; }
    public Es256KeyRing? SigningKeyRing { get; }
    public ServiceJwtValidationOptions? ValidationOptions { get; }
    public string OutboundIssuer { get; }
    public string McpAudience { get; }
    public string? ConfigurationError { get; }
    public string? SigningError { get; }

    public bool IsInboundConfigured => TrustedKeyRing is not null && ValidationOptions is not null;
    public bool IsSigningConfigured => SigningKeyRing is not null && !string.IsNullOrWhiteSpace(SigningKeyRing.ActiveKeyId);

    public AgentsAuthState(AgentsHostOptions options, ILogger<AgentsAuthState>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        OutboundIssuer = options.OutboundIssuer;
        McpAudience = options.McpAudience;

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

        if (options.IsSigningConfigured)
        {
            try
            {
                SigningKeyRing = options.BuildSigningKeyRing();
            }
            catch (Exception ex)
            {
                SigningError = $"{ex.GetType().Name}:0x{ex.HResult:X8}";
                logger?.LogError("Failed to load ES256 signing key ({ErrorType}, hresult=0x{HResult:X8}).", ex.GetType().Name, ex.HResult);
            }
        }
    }

    public string? MintMcpBearerToken(string subject = "sentinelops-agents", TimeSpan? lifetime = null)
    {
        if (!IsSigningConfigured)
        {
            return null;
        }

        return Es256ServiceJwt.IssueToken(
            SigningKeyRing!,
            issuer: OutboundIssuer,
            audience: McpAudience,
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
/// Fail-closed ES256 JWT authentication middleware for protected <c>/orchestrator/*</c> and
/// <c>POST /a2a/*</c> routes. Allows public GET discovery of signed AgentCards (<c>/.well-known/agent-card.json</c>).
/// </summary>
public sealed class AgentsEs256AuthMiddleware(RequestDelegate next, AgentsAuthState authState)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;
        var isProtectedOrchestrator = path.StartsWithSegments("/orchestrator", StringComparison.OrdinalIgnoreCase);
        var isA2A = path.StartsWithSegments("/a2a", StringComparison.OrdinalIgnoreCase);
        var isPublicAgentCard = isA2A &&
            HttpMethods.IsGet(context.Request.Method) &&
            (path.Value?.EndsWith("/.well-known/agent-card.json", StringComparison.OrdinalIgnoreCase) == true ||
             path.Value?.EndsWith("/agent-card.json", StringComparison.OrdinalIgnoreCase) == true);

        if (!isProtectedOrchestrator && (!isA2A || isPublicAgentCard))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!authState.IsInboundConfigured)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(new
            {
                error = authState.ConfigurationError ?? "Agents authentication is not configured. Set SENTINELOPS_JWKS_JSON."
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
