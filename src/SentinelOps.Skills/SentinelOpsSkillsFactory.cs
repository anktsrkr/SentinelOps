using Microsoft.Agents.AI;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;

namespace SentinelOps.Skills;

public sealed record SkillIsolationContext(string TenantId, string Role, string? AgentId = null)
{
    public string ToCacheIsolationKey()
    {
        var tenant = NormalizeSegment(TenantId);
        var role = NormalizeSegment(Role);
        var agent = string.IsNullOrWhiteSpace(AgentId) ? "default" : NormalizeSegment(AgentId);
        return $"tenant:{tenant}|role:{role}|agent:{agent}";
    }

    private static string NormalizeSegment(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        return value.Trim().ToLowerInvariant().Replace('|', '_').Replace(':', '_');
    }
}

public sealed record SentinelOpsSkillsOptions(
    string SkillsDirectory,
    Func<AgentSkillsSourceContext, CancellationToken, ValueTask<SkillIsolationContext>>? IsolationContextResolver = null,
    McpClient? McpClient = null,
    ILoggerFactory? LoggerFactory = null);

/// <summary>
/// Builds an <see cref="AgentSkillsProvider"/> aggregating local versioned <c>skills/*/SKILL.md</c>
/// playbooks via <see cref="AgentFileSkillsSource"/> and optional remote MCP skills via
/// <see cref="AgentMcpSkillsSource"/> with <c>.DisableCaching()</c> and role/tenant isolation keys.
/// </summary>
public static class SentinelOpsSkillsFactory
{
    public static readonly IReadOnlyList<string> RequiredPlaybooks =
    [
        "deploy-regression-rollback",
        "code-exception-patch-pr",
        "db-pool-exhaustion-mitigate",
        "feature-flag-canary-disable",
        "slo-verification-soak",
        "blameless-postmortem"
    ];

    public static Func<AgentSkillsSourceContext, CancellationToken, ValueTask<string>> BuildIsolationKeySelector(
        Func<AgentSkillsSourceContext, CancellationToken, ValueTask<SkillIsolationContext>>? resolver)
    {
        return async (context, ct) =>
        {
            if (resolver is not null)
            {
                var info = await resolver(context, ct).ConfigureAwait(false);
                return info.ToCacheIsolationKey();
            }

            var agentName = context.Agent?.Name ?? context.Agent?.Id ?? "anonymous";
            return new SkillIsolationContext("default", "agent", agentName).ToCacheIsolationKey();
        };
    }

    public static AgentSkillsSource CreateAggregatingSource(SentinelOpsSkillsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SkillsDirectory);

        var fileSource = new AgentFileSkillsSource(
            options.SkillsDirectory,
            scriptRunner: null,
            options: new AgentFileSkillsSourceOptions(),
            loggerFactory: options.LoggerFactory);

        var sources = new List<AgentSkillsSource> { fileSource };

        if (options.McpClient is not null)
        {
            var mcpOptions = new AgentMcpSkillsSourceOptions
            {
                CacheIsolationKeySelector = BuildIsolationKeySelector(options.IsolationContextResolver)
            };
            sources.Add(new AgentMcpSkillsSource(options.McpClient, mcpOptions, options.LoggerFactory));
        }

        return new AggregatingAgentSkillsSource(sources);
    }

    public static AgentSkillsProvider BuildProvider(SentinelOpsSkillsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SkillsDirectory);

        var builder = new AgentSkillsProviderBuilder();
        if (options.LoggerFactory is not null)
        {
            builder.UseLoggerFactory(options.LoggerFactory);
        }

        builder
            .UseSource(CreateAggregatingSource(options))
            .DisableCaching();

        if (options.McpClient is not null)
        {
            builder.UseMcpSkills(options.McpClient, new AgentMcpSkillsSourceOptions
            {
                CacheIsolationKeySelector = BuildIsolationKeySelector(options.IsolationContextResolver)
            });
        }

        return builder.Build();
    }

    public static async Task<IReadOnlyList<AgentSkill>> LoadFileSkillsAsync(
        string skillsDirectory,
        AIAgent? agent = null,
        ILoggerFactory? loggerFactory = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(skillsDirectory);

        var source = new AgentFileSkillsSource(
            skillsDirectory,
            scriptRunner: null,
            options: new AgentFileSkillsSourceOptions(),
            loggerFactory: loggerFactory);

        var context = new AgentSkillsSourceContext(agent ?? new CatalogDiscoveryAgent(), session: null);
        var skills = await source.GetSkillsAsync(context, cancellationToken).ConfigureAwait(false);
        return skills.ToArray();
    }

    /// <summary>Minimal non-invocable <see cref="AIAgent"/> used only for offline skill catalog discovery.</summary>
    public sealed class CatalogDiscoveryAgent : AIAgent
    {
        public override string? Name => "sentinelops-catalog";

        protected override ValueTask<AgentSession> CreateSessionCoreAsync(CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("CatalogDiscoveryAgent is only for skill discovery.");

        protected override ValueTask<AgentSession> DeserializeSessionCoreAsync(
            System.Text.Json.JsonElement serializedState,
            System.Text.Json.JsonSerializerOptions? jsonSerializerOptions = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("CatalogDiscoveryAgent is only for skill discovery.");

        protected override ValueTask<System.Text.Json.JsonElement> SerializeSessionCoreAsync(
            AgentSession session,
            System.Text.Json.JsonSerializerOptions? jsonSerializerOptions = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("CatalogDiscoveryAgent is only for skill discovery.");

        protected override Task<AgentResponse> RunCoreAsync(
            IEnumerable<Microsoft.Extensions.AI.ChatMessage> messages,
            AgentSession? session = null,
            AgentRunOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("CatalogDiscoveryAgent is only for skill discovery.");

        protected override IAsyncEnumerable<AgentResponseUpdate> RunCoreStreamingAsync(
            IEnumerable<Microsoft.Extensions.AI.ChatMessage> messages,
            AgentSession? session = null,
            AgentRunOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException("CatalogDiscoveryAgent is only for skill discovery.");
    }
}
