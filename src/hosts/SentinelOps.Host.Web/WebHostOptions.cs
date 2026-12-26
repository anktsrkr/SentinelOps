using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Web;

public sealed class WebHostOptions
{
    public string WebBaseUrl { get; }
    public string AgentsBaseUrl { get; }
    public string McpBaseUrl { get; }
    public string CheckoutBaseUrl { get; }
    public string GrafanaUrl { get; }

    public string? NeonDatabaseUrl { get; }
    public string? UpstashRedisRestUrl { get; }
    public string? UpstashRedisRestToken { get; }

    public string? GrafanaWebhookSecret { get; }
    public string? SlackSigningSecret { get; }
    public string? GitHubWebhookSecret { get; }

    public string? ClerkSecretKey { get; }
    public string? ClerkPublishableKey { get; }
    public string? ClerkIssuer { get; }
    public string? ClerkJwksJson { get; }
    public IReadOnlySet<string> ClerkOperatorUserIds { get; }

    public string? JwksJson { get; }
    public string? PrivateKeyPem { get; }
    public string? KeyId { get; }
    public string OutboundIssuer { get; }
    public string AgentsAudience { get; }
    public string CheckoutAudience { get; }
    public int FaultTrafficCount { get; }
    public bool DemoFaultInjectionEnabled { get; }

    public TimeSpan HttpTimeout { get; }

    public bool IsPostgresConfigured => !string.IsNullOrWhiteSpace(NeonDatabaseUrl);
    public bool IsRedisConfigured => !string.IsNullOrWhiteSpace(UpstashRedisRestUrl) && !string.IsNullOrWhiteSpace(UpstashRedisRestToken);
    public bool IsClerkConfigured => !string.IsNullOrWhiteSpace(ClerkSecretKey) && (!string.IsNullOrWhiteSpace(ClerkIssuer) || !string.IsNullOrWhiteSpace(ClerkJwksJson));
    public bool IsSigningConfigured => !string.IsNullOrWhiteSpace(PrivateKeyPem) && !string.IsNullOrWhiteSpace(KeyId);

    public WebHostOptions(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        WebBaseUrl = NormalizeBaseUrl(configuration["WEB_BASE_URL"], "https://sentinelops-web.flyasp.net");
        AgentsBaseUrl = NormalizeBaseUrl(configuration["AGENTS_BASE_URL"], "https://sentinelops-agents.flyasp.net");
        McpBaseUrl = NormalizeBaseUrl(configuration["MCP_BASE_URL"], "https://sentinelops-mcp.tryasp.net");
        CheckoutBaseUrl = NormalizeBaseUrl(configuration["CHECKOUT_BASE_URL"], "https://sentinelops-checkout.flyasp.net");
        GrafanaUrl = NormalizeBaseUrl(configuration["GRAFANA_URL"], "https://savvypig3149.grafana.net");

        NeonDatabaseUrl = NullIfWhiteSpace(configuration["NEON_DATABASE_URL"]);
        UpstashRedisRestUrl = NullIfWhiteSpace(configuration["UPSTASH_REDIS_REST_URL"]);
        UpstashRedisRestToken = NullIfWhiteSpace(configuration["UPSTASH_REDIS_REST_TOKEN"]);

        GrafanaWebhookSecret = NullIfWhiteSpace(configuration["GRAFANA_WEBHOOK_SECRET"]);
        SlackSigningSecret = NullIfWhiteSpace(configuration["SLACK_SIGNING_SECRET"]);
        // GitHub blocks GITHUB_* secret names; prefer DEMO_GITHUB_WEBHOOK_SECRET.
        GitHubWebhookSecret = NullIfWhiteSpace(configuration["DEMO_GITHUB_WEBHOOK_SECRET"])
            ?? NullIfWhiteSpace(configuration["GITHUB_WEBHOOK_SECRET"]);

        ClerkSecretKey = NullIfWhiteSpace(configuration["CLERK_SECRET_KEY"]);
        ClerkPublishableKey = NullIfWhiteSpace(configuration["VITE_CLERK_PUBLISHABLE_KEY"]);
        ClerkJwksJson = NullIfWhiteSpace(configuration["CLERK_JWKS_JSON"]);
        ClerkIssuer = NullIfWhiteSpace(configuration["CLERK_ISSUER"]) ?? TryExtractClerkIssuer(ClerkPublishableKey);

        var rawOps = NullIfWhiteSpace(configuration["CLERK_OPERATOR_USER_IDS"]);
        var opSet = new HashSet<string>(StringComparer.Ordinal);
        if (rawOps is not null)
        {
            foreach (var part in rawOps.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                opSet.Add(part);
            }
        }
        ClerkOperatorUserIds = opSet;

        JwksJson = NullIfWhiteSpace(configuration["SENTINELOPS_JWKS_JSON"]);
        PrivateKeyPem = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_PRIVATE_KEY_PEM"]);
        KeyId = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_KEY_ID"]);
        OutboundIssuer = NullIfWhiteSpace(configuration["WEB_JWT_ISSUER"]) ?? "sentinelops-web";
        AgentsAudience = NullIfWhiteSpace(configuration["AGENTS_JWT_AUDIENCE"]) ?? "sentinelops-agents";
        CheckoutAudience = NullIfWhiteSpace(configuration["CHECKOUT_JWT_AUDIENCE"]) ?? "sentinelops-checkout";
        FaultTrafficCount = Math.Clamp(configuration.GetValue("DEMO_FAULT_TRAFFIC_COUNT", 8), 0, 30);
        DemoFaultInjectionEnabled = configuration.GetValue("DEMO_FAULT_INJECTION_ENABLED", true);

        HttpTimeout = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("WEB_HTTP_TIMEOUT_SECONDS", 180), 5, 300));
    }

    public Es256KeyRing? BuildSigningKeyRing() =>
        IsSigningConfigured ? Es256KeyRing.FromPemAndJwks(KeyId, PrivateKeyPem, JwksJson) : null;

    /// <summary>
    /// Extracts the Clerk Frontend API issuer URL (<c>https://&lt;domain&gt;</c>) from a
    /// standard publishable key (<c>pk_test_&lt;base64&gt;</c> or <c>pk_live_&lt;base64&gt;</c>).
    /// </summary>
    public static string? TryExtractClerkIssuer(string? publishableKey)
    {
        if (string.IsNullOrWhiteSpace(publishableKey))
        {
            return null;
        }

        string? encoded = null;
        if (publishableKey.StartsWith("pk_test_", StringComparison.Ordinal))
        {
            encoded = publishableKey["pk_test_".Length..];
        }
        else if (publishableKey.StartsWith("pk_live_", StringComparison.Ordinal))
        {
            encoded = publishableKey["pk_live_".Length..];
        }

        if (string.IsNullOrWhiteSpace(encoded))
        {
            return null;
        }

        try
        {
            var padded = encoded + new string('=', (4 - encoded.Length % 4) % 4);
            var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(padded)).TrimEnd('$', ' ');
            if (string.IsNullOrWhiteSpace(decoded) || !decoded.Contains('.'))
            {
                return null;
            }
            return $"https://{decoded}";
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string NormalizeBaseUrl(string? value, string fallback) =>
        (NullIfWhiteSpace(value) ?? fallback).TrimEnd('/');

    private static string? NullIfWhiteSpace(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
