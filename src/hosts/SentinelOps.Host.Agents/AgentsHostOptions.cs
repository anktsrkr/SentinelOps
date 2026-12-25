using SentinelOps.A2A.Hosting;

namespace SentinelOps.Host.Agents;

public sealed class AgentsHostOptions
{
    public string AgentsBaseUrl { get; }
    public string WebBaseUrl { get; }
    public string McpBaseUrl { get; }
    public string CheckoutBaseUrl { get; }

    public string? OpenAiApiKey { get; }
    public string OpenAiBaseUrl { get; }
    public string OpenAiModel { get; }
    public int OpenAiMaxTokens { get; }
    public TimeSpan LlmTimeout { get; }

    public string? JwksJson { get; }
    public string? PrivateKeyPem { get; }
    public string? KeyId { get; }
    public string ExpectedIssuer { get; }
    public string ExpectedAudience { get; }
    public string OutboundIssuer { get; }
    public string McpAudience { get; }

    public string? NeonDatabaseUrl { get; }
    public string? UpstashRedisRestUrl { get; }
    public string? UpstashRedisRestToken { get; }

    public string SkillsDirectory { get; }
    public string TargetServiceName { get; }
    public string TargetEnvironment { get; }
    public int SoakWindowSeconds { get; }
    public TimeSpan HttpTimeout { get; }

    public bool IsInboundAuthConfigured => !string.IsNullOrWhiteSpace(JwksJson);
    public bool IsSigningConfigured => !string.IsNullOrWhiteSpace(PrivateKeyPem) && !string.IsNullOrWhiteSpace(KeyId);
    public bool IsLlmConfigured => !string.IsNullOrWhiteSpace(OpenAiApiKey) && !string.IsNullOrWhiteSpace(OpenAiBaseUrl) && !string.IsNullOrWhiteSpace(OpenAiModel);
    public bool IsRedisConfigured => !string.IsNullOrWhiteSpace(UpstashRedisRestUrl) && !string.IsNullOrWhiteSpace(UpstashRedisRestToken);
    public bool IsPostgresConfigured => !string.IsNullOrWhiteSpace(NeonDatabaseUrl);

    public AgentsHostOptions(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        AgentsBaseUrl = NormalizeBaseUrl(configuration["AGENTS_BASE_URL"], "https://sentinelops-agents.flyasp.net");
        WebBaseUrl = NormalizeBaseUrl(configuration["WEB_BASE_URL"], "https://sentinelops-web.flyasp.net");
        McpBaseUrl = NormalizeBaseUrl(configuration["MCP_BASE_URL"], "https://sentinelops-mcp.tryasp.net");
        CheckoutBaseUrl = NormalizeBaseUrl(configuration["CHECKOUT_BASE_URL"], "https://sentinelops-checkout.flyasp.net");

        OpenAiApiKey = NullIfWhiteSpace(configuration["OPENAI_API_KEY"]);
        OpenAiBaseUrl = NormalizeBaseUrl(configuration["OPENAI_BASE_URL"], "https://api.openai.com/v1");
        OpenAiModel = NullIfWhiteSpace(configuration["OPENAI_MODEL"]) ?? "@cf/google/gemma-4-26b-a4b-it";
        OpenAiMaxTokens = Math.Clamp(configuration.GetValue("OPENAI_MAX_TOKENS", 2048), 256, 8192);
        LlmTimeout = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("OPENAI_TIMEOUT_SECONDS", 45), 5, 120));

        JwksJson = NullIfWhiteSpace(configuration["SENTINELOPS_JWKS_JSON"]);
        PrivateKeyPem = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_PRIVATE_KEY_PEM"]);
        KeyId = NullIfWhiteSpace(configuration["SENTINELOPS_JWT_KEY_ID"]);

        ExpectedIssuer = NullIfWhiteSpace(configuration["AGENTS_JWT_ISSUER"]) ?? "sentinelops-web";
        ExpectedAudience = NullIfWhiteSpace(configuration["AGENTS_JWT_AUDIENCE"]) ?? "sentinelops-agents";
        OutboundIssuer = NullIfWhiteSpace(configuration["MCP_JWT_ISSUER"]) ?? "sentinelops-agents";
        McpAudience = NullIfWhiteSpace(configuration["MCP_JWT_AUDIENCE"]) ?? "sentinelops-mcp";

        NeonDatabaseUrl = NullIfWhiteSpace(configuration["NEON_DATABASE_URL"]);
        UpstashRedisRestUrl = NullIfWhiteSpace(configuration["UPSTASH_REDIS_REST_URL"]);
        UpstashRedisRestToken = NullIfWhiteSpace(configuration["UPSTASH_REDIS_REST_TOKEN"]);

        SkillsDirectory = ResolveSkillsDirectory(configuration["SKILLS_DIRECTORY"]);
        TargetServiceName = NullIfWhiteSpace(configuration["TARGET_SERVICE_NAME"]) ?? "sentinelops-checkout";
        TargetEnvironment = NullIfWhiteSpace(configuration["TARGET_ENVIRONMENT"]) ?? "prod";
        SoakWindowSeconds = Math.Clamp(configuration.GetValue("AGENTS_SOAK_SECONDS", 3), 0, 120);
        HttpTimeout = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("AGENTS_HTTP_TIMEOUT_SECONDS", 20), 2, 60));
    }

    public Es256KeyRing? BuildTrustedKeyRing() =>
        IsInboundAuthConfigured ? Es256KeyRing.FromPinnedJwks(JwksJson!) : null;

    public Es256KeyRing? BuildSigningKeyRing() =>
        IsSigningConfigured ? Es256KeyRing.FromPemAndJwks(KeyId, PrivateKeyPem, JwksJson) : null;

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
