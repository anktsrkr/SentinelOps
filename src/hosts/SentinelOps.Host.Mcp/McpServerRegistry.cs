using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using ModelContextProtocol.Server;
using SentinelOps.Host.Mcp.Tools;

namespace SentinelOps.Host.Mcp;

public sealed record McpServerDefinition(
    string RouteSegment,
    string ServerName,
    string Instructions,
    IReadOnlyList<McpServerTool> Tools);

/// <summary>
/// Builds and indexes the 5 SentinelOps MCP tool servers strictly aligned with <c>ToolRiskCatalog.Default</c>.
/// Follows the official <c>modelcontextprotocol/csharp-sdk</c> per-route <c>ToolCollection</c> pattern.
/// </summary>
public sealed class McpServerRegistry
{
    public const string ServerVersion = "1.0.0";

    private readonly Dictionary<string, McpServerDefinition> _byRoute;

    public IReadOnlyCollection<McpServerDefinition> Servers => _byRoute.Values;

    public McpServerRegistry(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);

        var definitions = new[]
        {
            new McpServerDefinition(
                "observability",
                "mcp-observability",
                "Tier 0 read-only telemetry queries for Grafana Cloud (Mimir, Loki, Tempo) and recent checkout deployments.",
                BuildTools(typeof(ObservabilityTools), services)),
            new McpServerDefinition(
                "github",
                "mcp-github",
                "Scoped GitHub repository inspection and fix/* draft pull request creation for the demo checkout repo only.",
                BuildTools(typeof(GitHubTools), services)),
            new McpServerDefinition(
                "runtime-ops",
                "mcp-runtime-ops",
                "Checkout runtime inspection, Tier 1 reversible tuning/annotations, and Tier 2 ES256-authenticated operations.",
                BuildTools(typeof(RuntimeOpsTools), services)),
            new McpServerDefinition(
                "skills",
                "mcp-skills-registry",
                "Read-only catalog of versioned SKILL.md operational playbooks with tenant/role/agent cache isolation keys.",
                BuildTools(typeof(SkillsTools), services)),
            new McpServerDefinition(
                "comms",
                "mcp-comms",
                "Slack incident updates and Block Kit Tier 2 approval cards with payloadSha256 digest binding.",
                BuildTools(typeof(CommsTools), services))
        };

        _byRoute = definitions.ToDictionary(d => d.RouteSegment, StringComparer.OrdinalIgnoreCase);
    }

    public bool TryGetByRoute(string? routeSegment, out McpServerDefinition definition)
    {
        if (string.IsNullOrWhiteSpace(routeSegment))
        {
            definition = null!;
            return false;
        }

        return _byRoute.TryGetValue(routeSegment.Trim(), out definition!);
    }

    private static McpServerTool[] BuildTools(
        [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicMethods)] Type toolType,
        IServiceProvider services)
    {
        var tools = new List<McpServerTool>();
        var methods = toolType.GetMethods(BindingFlags.Public | BindingFlags.Static)
            .Where(m => m.GetCustomAttribute<McpServerToolAttribute>() is not null);

        var options = new McpServerToolCreateOptions
        {
            Services = services
        };

        foreach (var method in methods)
        {
            tools.Add(McpServerTool.Create(method, target: null, options));
        }

        return [.. tools];
    }
}
