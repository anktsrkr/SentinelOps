using SentinelOps.Contracts;

namespace SentinelOps.Policy;

public sealed record ToolPolicyEntry(
    string McpServer,
    string ToolName,
    RiskTier Tier,
    int MaxCallsPerIncident,
    string Description);

/// <summary>
/// Explicit fail-closed allow-list mapping <c>(mcpServer, toolName)</c> to <see cref="RiskTier"/>
/// and per-incident call caps. Any tool not present is denied.
/// </summary>
public sealed class ToolRiskCatalog
{
    private readonly Dictionary<(string Server, string Tool), ToolPolicyEntry> _byQualified;
    private readonly Dictionary<string, ToolPolicyEntry> _byToolName;

    public ToolRiskCatalog(IEnumerable<ToolPolicyEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        _byQualified = new Dictionary<(string, string), ToolPolicyEntry>(QualifiedToolComparer.Instance);
        _byToolName = new Dictionary<string, ToolPolicyEntry>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in entries)
        {
            _byQualified[(entry.McpServer, entry.ToolName)] = entry;
            _byToolName.TryAdd(entry.ToolName, entry);
        }
    }

    public static ToolRiskCatalog Default { get; } = new(
    [
        // Observability MCP (Tier 0 read-only)
        new("mcp-observability", "query_prometheus", RiskTier.Tier0ReadOnly, 20, "Query PromQL metrics"),
        new("mcp-observability", "query_loki", RiskTier.Tier0ReadOnly, 20, "Query bounded Loki log streams"),
        new("mcp-observability", "query_tempo", RiskTier.Tier0ReadOnly, 15, "Fetch trace spans by correlation ID"),
        new("mcp-observability", "list_recent_deploys", RiskTier.Tier0ReadOnly, 10, "List recent deployments"),

        // GitHub MCP (Tier 0 read, Tier 1 reversible PRs)
        new("mcp-github", "get_commit_diff", RiskTier.Tier0ReadOnly, 15, "Read commit diff in demo repo"),
        new("mcp-github", "read_repo_file", RiskTier.Tier0ReadOnly, 25, "Read source file from demo repo"),
        new("mcp-github", "search_repo_code", RiskTier.Tier0ReadOnly, 15, "Search source code in demo repo"),
        new("mcp-github", "open_fix_pr", RiskTier.Tier1Reversible, 2, "Open a draft/reviewable fix pull request"),
        new("mcp-github", "comment_on_pr", RiskTier.Tier1Reversible, 5, "Post diagnostic note on a PR"),

        // Runtime Ops MCP (Tier 0 read, Tier 1 reversible config, Tier 2 prod mutation)
        new("mcp-runtime-ops", "get_service_health", RiskTier.Tier0ReadOnly, 30, "Check service health & SLOs"),
        new("mcp-runtime-ops", "list_feature_flags", RiskTier.Tier0ReadOnly, 10, "List runtime feature flags"),
        new("mcp-runtime-ops", "update_retry_budget", RiskTier.Tier1Reversible, 3, "Adjust outbound retry budget"),
        new("mcp-runtime-ops", "patch_cache_policy", RiskTier.Tier1Reversible, 3, "Rebalance cache TTL policy"),
        new("mcp-runtime-ops", "create_grafana_annotation", RiskTier.Tier1Reversible, 5, "Annotate incident timeline in Grafana"),
        new("mcp-runtime-ops", "rollback_release", RiskTier.Tier2ProdMutation, 2, "Roll back service release to prior known-good tag"),
        new("mcp-runtime-ops", "deploy_release", RiskTier.Tier2ProdMutation, 2, "Deploy specified release tag"),
        new("mcp-runtime-ops", "set_feature_flag", RiskTier.Tier2ProdMutation, 3, "Toggle production feature flag"),
        new("mcp-runtime-ops", "restart_service_pool", RiskTier.Tier2ProdMutation, 2, "Recycle connection/worker pool"),

        // Skills Registry MCP (Tier 0 read-only)
        new("mcp-skills-registry", "list_skills", RiskTier.Tier0ReadOnly, 20, "List available operational SKILL.md playbooks"),
        new("mcp-skills-registry", "get_skill_playbook", RiskTier.Tier0ReadOnly, 20, "Read a specific SKILL.md playbook"),

        // Comms MCP (Tier 1 reversible notifications)
        new("mcp-comms", "post_incident_update", RiskTier.Tier1Reversible, 10, "Post an incident status update to Slack"),
        new("mcp-comms", "post_approval_card", RiskTier.Tier1Reversible, 5, "Post a Tier 2 Block Kit approval card to Slack")
    ]);

    public IReadOnlyCollection<ToolPolicyEntry> Entries => _byQualified.Values;

    public bool TryResolve(string mcpServer, string toolName, out ToolPolicyEntry entry)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            entry = null!;
            return false;
        }

        if (!string.IsNullOrWhiteSpace(mcpServer) &&
            _byQualified.TryGetValue((mcpServer, toolName), out var qualified))
        {
            entry = qualified;
            return true;
        }

        entry = null!;
        return false;
    }

    public bool TryResolveByToolName(string toolName, out ToolPolicyEntry entry)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            entry = null!;
            return false;
        }

        return _byToolName.TryGetValue(toolName, out entry!);
    }

    private sealed class QualifiedToolComparer : IEqualityComparer<(string Server, string Tool)>
    {
        public static readonly QualifiedToolComparer Instance = new();

        public bool Equals((string Server, string Tool) x, (string Server, string Tool) y) =>
            string.Equals(x.Server, y.Server, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Tool, y.Tool, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Server, string Tool) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Server),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Tool));
    }
}
