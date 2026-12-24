using ModelContextProtocol.Protocol;
using SentinelOps.Skills;

namespace SentinelOps.Host.Mcp.Clients;

public sealed class SkillsRegistryClient
{
    private readonly McpHostOptions _options;
    private readonly ILoggerFactory _loggerFactory;

    public SkillsRegistryClient(McpHostOptions options, ILoggerFactory loggerFactory)
    {
        _options = options;
        _loggerFactory = loggerFactory;
    }

    public async Task<CallToolResult> ListSkillsAsync(
        string? tenantId = null,
        string? role = null,
        string? agentId = null,
        CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(_options.SkillsDirectory))
        {
            return McpToolHelpers.ErrorResult("Skills directory not found.", statusCode: 503, code: "skills_missing");
        }

        var isolation = new SkillIsolationContext(
            TenantId: string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId,
            Role: string.IsNullOrWhiteSpace(role) ? "agent" : role,
            AgentId: agentId);

        var skills = await SentinelOpsSkillsFactory.LoadFileSkillsAsync(
            _options.SkillsDirectory,
            loggerFactory: _loggerFactory,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return McpToolHelpers.SuccessJson(new
        {
            cacheIsolationKey = isolation.ToCacheIsolationKey(),
            count = skills.Count,
            skills = skills.Select(s => new
            {
                name = s.Frontmatter.Name,
                description = s.Frontmatter.Description,
                compatibility = s.Frontmatter.Compatibility,
                allowedTools = s.Frontmatter.AllowedTools
            }).OrderBy(s => s.name, StringComparer.OrdinalIgnoreCase).ToArray()
        }, _options.MaxResponseBytes);
    }

    public async Task<CallToolResult> GetSkillPlaybookAsync(
        string skillName,
        string? tenantId = null,
        string? role = null,
        string? agentId = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(skillName))
        {
            return McpToolHelpers.ErrorResult("skillName is required.");
        }

        var normalized = skillName.Trim();
        if (normalized.Contains('/') || normalized.Contains('\\') || normalized.Contains("..", StringComparison.Ordinal))
        {
            return McpToolHelpers.ErrorResult("Invalid skillName.", statusCode: 400, code: "invalid_skill_name");
        }

        if (!Directory.Exists(_options.SkillsDirectory))
        {
            return McpToolHelpers.ErrorResult("Skills directory not found.", statusCode: 503, code: "skills_missing");
        }

        var isolation = new SkillIsolationContext(
            TenantId: string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId,
            Role: string.IsNullOrWhiteSpace(role) ? "agent" : role,
            AgentId: agentId);

        var skills = await SentinelOpsSkillsFactory.LoadFileSkillsAsync(
            _options.SkillsDirectory,
            loggerFactory: _loggerFactory,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        var match = skills.FirstOrDefault(s =>
            string.Equals(s.Frontmatter.Name, normalized, StringComparison.OrdinalIgnoreCase));

        if (match is null)
        {
            return McpToolHelpers.ErrorResult($"Skill '{normalized}' not found.", statusCode: 404, code: "skill_not_found");
        }

        var rootFull = Path.GetFullPath(_options.SkillsDirectory);
        var candidatePath = Path.GetFullPath(Path.Combine(rootFull, match.Frontmatter.Name, "SKILL.md"));
        if (!candidatePath.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase) || !File.Exists(candidatePath))
        {
            return McpToolHelpers.ErrorResult($"SKILL.md file missing for '{normalized}'.", statusCode: 404, code: "skill_file_missing");
        }

        var content = await File.ReadAllTextAsync(candidatePath, cancellationToken).ConfigureAwait(false);

        return McpToolHelpers.SuccessJson(new
        {
            cacheIsolationKey = isolation.ToCacheIsolationKey(),
            name = match.Frontmatter.Name,
            description = match.Frontmatter.Description,
            allowedTools = match.Frontmatter.AllowedTools,
            content = McpToolHelpers.ScrubAndTruncate(content, _options.MaxResponseBytes - 1024)
        }, _options.MaxResponseBytes);
    }
}
