using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Mcp;

public sealed class McpHostOptions
{
    public string GrafanaUrl { get; }
    public string? GrafanaApiToken { get; }
    public string? GrafanaPrometheusUid { get; }
    public string? GrafanaLokiUid { get; }
    public string? GrafanaTempoUid { get; }

    public string CheckoutBaseUrl { get; }

    public string DemoGitHubRepo { get; }
    public string? DemoGitHubToken { get; }
    public string GitHubApiBaseUrl { get; }

    public string? SlackBotToken { get; }
    public string? SlackChannelId { get; }
    public string SlackApiBaseUrl { get; }

    public string? JwksJson { get; }
    public string? PrivateKeyPem { get; }
    public string? KeyId { get; }
    public string ExpectedIssuer { get; }
    public string ExpectedAudience { get; }
    public string OutboundIssuer { get; }
    public string CheckoutAudience { get; }

    public string SkillsDirectory { get; }
    public int MaxResponseBytes { get; }
    public TimeSpan HttpTimeout { get; }

    public bool IsInboundAuthConfigured => !string.IsNullOrWhiteSpace(JwksJson);
    public bool IsOutboundSigningConfigured => !string.IsNullOrWhiteSpace(PrivateKeyPem) && !string.IsNullOrWhiteSpace(KeyId);

    public McpHostOptions(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        GrafanaUrl = NormalizeBaseUrl(configuration["GRAFANA_URL"], "https://savvypig3149.grafana.net");
        GrafanaApiToken = NullIfWhiteSpace(configuration["GRAFANA_API_TOKEN"]);
        GrafanaPrometheusUid = NullIfWhiteSpace(configuration["GRAFANA_PROMETHEUS_UID"]);
        GrafanaLokiUid = NullIfWhiteSpace(configuration["GRAFANA_LOKI_UID"]);
        GrafanaTempoUid = NullIfWhiteSpace(configuration["GRAFANA_TEMPO_UID"]);

        CheckoutBaseUrl = NormalizeBaseUrl(configuration["CHECKOUT_BASE_URL"], "https://sentinelops-checkout.flyasp.net");

        DemoGitHubRepo = NullIfWhiteSpace(configuration["DEMO_GITHUB_REPO"]) ?? "anktsrkr/sentinelops-checkout-demo";
        DemoGitHubToken = NullIfWhiteSpace(configuration["DEMO_GITHUB_TOKEN"]);
        GitHubApiBaseUrl = NormalizeBaseUrl(configuration["GITHUB_API_BASE_URL"], "https://api.github.com");

        SlackBotToken = NullIfWhiteSpace(configuration["SLACK_BOT_TOKEN"]);
        SlackChannelId = NullIfWhiteSpace(configuration["SLACK_CHANNEL_ID"]);
        SlackApiBaseUrl = NormalizeBaseUrl(configuration["SLACK_API_BASE_URL"], "https://slack.com/api");

        JwksJson = NullIfWhiteSpace(configuration["SENTINELOPS_JWKS_JSON"]);
        PrivateKeyPem = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_PRIVATE_KEY_PEM"]);
        KeyId = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_KEY_ID"]);

        ExpectedIssuer = NullIfWhiteSpace(configuration["MCP_JWT_ISSUER"]) ?? "sentinelops-agents";
        ExpectedAudience = NullIfWhiteSpace(configuration["MCP_JWT_AUDIENCE"]) ?? "sentinelops-mcp";
        OutboundIssuer = NullIfWhiteSpace(configuration["MCP_OUTBOUND_JWT_ISSUER"]) ?? "sentinelops-mcp";
        CheckoutAudience = NullIfWhiteSpace(configuration["CHECKOUT_JWT_AUDIENCE"]) ?? "sentinelops-checkout";

        SkillsDirectory = ResolveSkillsDirectory(configuration["SKILLS_DIRECTORY"]);
        MaxResponseBytes = Math.Clamp(configuration.GetValue("MCP_MAX_RESPONSE_BYTES", McpToolHelpers.DefaultMaxResponseBytes), 2048, 65_536);
        HttpTimeout = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("MCP_HTTP_TIMEOUT_SECONDS", 15), 2, 60));
    }

    public Es256KeyRing? BuildTrustedKeyRing() =>
        IsInboundAuthConfigured ? Es256KeyRing.FromPinnedJwks(JwksJson!) : null;

    public Es256KeyRing? BuildSigningKeyRing() =>
        IsOutboundSigningConfigured ? Es256KeyRing.FromPemAndJwks(KeyId, PrivateKeyPem, JwksJson) : null;

    private static string ResolveSkillsDirectory(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured.Trim();
        }

        var local = Path.Combine(AppContext.BaseDirectory, "skills");
        if (Directory.Exists(local))
        {
            return local;
        }

        var cwd = Path.Combine(Directory.GetCurrentDirectory(), "skills");
        if (Directory.Exists(cwd))
        {
            return cwd;
        }

        return local;
    }

    private static string NormalizeBaseUrl(string? value, string fallback) =>
        (NullIfWhiteSpace(value) ?? fallback).TrimEnd('/');

    private static string? NullIfWhiteSpace(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
