using System.ComponentModel;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using SentinelOps.Host.Mcp.Clients;

namespace SentinelOps.Host.Mcp.Tools;

[McpServerToolType]
public static class ObservabilityTools
{
    [McpServerTool(Name = "query_prometheus", Title = "Query Prometheus", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Query PromQL metrics from Grafana Cloud Mimir/Prometheus for sentinelops-checkout.")]
    public static Task<CallToolResult> QueryPrometheus(
        ObservabilityClient client,
        [Description("PromQL expression to execute.")] string query,
        [Description("Optional RFC3339 or Unix timestamp range start.")] string? start = null,
        [Description("Optional RFC3339 or Unix timestamp range end.")] string? end = null,
        [Description("Optional step duration (default 60s).")] string? step = null,
        CancellationToken cancellationToken = default) =>
        client.QueryPrometheusAsync(query, start, end, step, cancellationToken);

    [McpServerTool(Name = "query_loki", Title = "Query Loki", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Query bounded LogQL log streams from Grafana Cloud Loki.")]
    public static Task<CallToolResult> QueryLoki(
        ObservabilityClient client,
        [Description("LogQL selector or query expression.")] string selectorOrQuery,
        [Description("Optional Unix nanosecond start timestamp.")] string? start = null,
        [Description("Optional Unix nanosecond end timestamp.")] string? end = null,
        [Description("Maximum log entries to return (1-200).")] int limit = 50,
        CancellationToken cancellationToken = default) =>
        client.QueryLokiAsync(selectorOrQuery, start, end, limit, cancellationToken);

    [McpServerTool(Name = "query_tempo", Title = "Query Tempo", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Fetch distributed trace spans from Grafana Cloud Tempo by trace ID or TraceQL expression.")]
    public static Task<CallToolResult> QueryTempo(
        ObservabilityClient client,
        [Description("Hex OpenTelemetry trace ID to fetch.")] string? traceId = null,
        [Description("TraceQL search query when traceId is omitted.")] string? traceql = null,
        [Description("Maximum traces to return for TraceQL search (1-50).")] int limit = 20,
        CancellationToken cancellationToken = default) =>
        client.QueryTempoAsync(traceId, traceql, limit, cancellationToken);

    [McpServerTool(Name = "list_recent_deploys", Title = "List Recent Deploys", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("List recent deployments for sentinelops-checkout.")]
    public static Task<CallToolResult> ListRecentDeploys(
        ObservabilityClient client,
        [Description("Maximum deployments to return (1-50).")] int limit = 20,
        CancellationToken cancellationToken = default) =>
        client.ListRecentDeploysAsync(limit, cancellationToken);
}

[McpServerToolType]
public static class GitHubTools
{
    [McpServerTool(Name = "get_commit_diff", Title = "Get Commit Diff", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Read commit diff between two refs strictly inside the scoped demo repository.")]
    public static Task<CallToolResult> GetCommitDiff(
        GitHubDemoClient client,
        [Description("Base tag, branch, or commit SHA (e.g. v2.3.7).")] string baseRef,
        [Description("Head tag, branch, or commit SHA (e.g. v2.3.8).")] string headRef,
        [Description("Optional repo name; must match the configured demo repository.")] string? repo = null,
        CancellationToken cancellationToken = default) =>
        client.GetCommitDiffAsync(baseRef, headRef, repo, cancellationToken);

    [McpServerTool(Name = "read_repo_file", Title = "Read Repo File", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Read a source file from the scoped demo repository.")]
    public static Task<CallToolResult> ReadRepoFile(
        GitHubDemoClient client,
        [Description("Relative file path inside the repository.")] string filePath,
        [Description("Optional branch, tag, or commit SHA.")] string? gitRef = null,
        [Description("Optional repo name; must match the configured demo repository.")] string? repo = null,
        CancellationToken cancellationToken = default) =>
        client.ReadRepoFileAsync(filePath, gitRef, repo, cancellationToken);

    [McpServerTool(Name = "search_repo_code", Title = "Search Repo Code", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Search source code strictly inside the scoped demo repository.")]
    public static Task<CallToolResult> SearchRepoCode(
        GitHubDemoClient client,
        [Description("GitHub code search query.")] string query,
        [Description("Optional repo name; must match the configured demo repository.")] string? repo = null,
        CancellationToken cancellationToken = default) =>
        client.SearchRepoCodeAsync(query, repo, cancellationToken);

    [McpServerTool(Name = "open_fix_pr", Title = "Open Fix PR", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Create a fix/* branch, commit a patched file, and open a reviewable pull request (never pushes to main).")]
    public static Task<CallToolResult> OpenFixPr(
        GitHubDemoClient client,
        [Description("New head branch name (must start with 'fix/').")] string headBranch,
        [Description("Pull request title.")] string title,
        [Description("Pull request markdown description.")] string body,
        [Description("Relative path of the file to update on the fix/* branch.")] string filePath,
        [Description("Full updated file content.")] string updatedContent,
        [Description("Base branch (default 'main').")] string baseBranch = "main",
        [Description("Optional repo name; must match the configured demo repository.")] string? repo = null,
        [Description("Open PR as draft (default true).")] bool draft = true,
        CancellationToken cancellationToken = default) =>
        client.OpenFixPrAsync(headBranch, title, body, filePath, updatedContent, baseBranch, repo, draft, cancellationToken);

    [McpServerTool(Name = "comment_on_pr", Title = "Comment On PR", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Post a diagnostic comment on a pull request in the scoped demo repository.")]
    public static Task<CallToolResult> CommentOnPr(
        GitHubDemoClient client,
        [Description("Pull request number.")] int pullNumber,
        [Description("Comment markdown body.")] string commentBody,
        [Description("Optional repo name; must match the configured demo repository.")] string? repo = null,
        CancellationToken cancellationToken = default) =>
        client.CommentOnPrAsync(pullNumber, commentBody, repo, cancellationToken);
}

[McpServerToolType]
public static class RuntimeOpsTools
{
    [McpServerTool(Name = "get_service_health", Title = "Get Service Health", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("Check sentinelops-checkout status, active faults, error rate, and p95 latency.")]
    public static Task<CallToolResult> GetServiceHealth(
        RuntimeOpsClient client,
        CancellationToken cancellationToken = default) =>
        client.GetServiceHealthAsync(cancellationToken);

    [McpServerTool(Name = "list_feature_flags", Title = "List Feature Flags", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true)]
    [Description("List runtime feature flags for sentinelops-checkout.")]
    public static Task<CallToolResult> ListFeatureFlags(
        RuntimeOpsClient client,
        CancellationToken cancellationToken = default) =>
        client.ListFeatureFlagsAsync(cancellationToken);

    [McpServerTool(Name = "update_retry_budget", Title = "Update Retry Budget", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Adjust outbound retry budget policy (Tier 1 reversible).")]
    public static Task<CallToolResult> UpdateRetryBudget(
        RuntimeOpsClient client,
        [Description("Target service name.")] string service,
        [Description("Maximum retry attempts (0-10).")] int maxRetries,
        [Description("Retry backoff in milliseconds (50-10000).")] int backoffMs,
        [Description("Optional idempotency key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.UpdateRetryBudgetAsync(service, maxRetries, backoffMs, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "patch_cache_policy", Title = "Patch Cache Policy", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Rebalance cache TTL policy (Tier 1 reversible).")]
    public static Task<CallToolResult> PatchCachePolicy(
        RuntimeOpsClient client,
        [Description("Target service name.")] string service,
        [Description("Cache TTL in seconds (5-3600).")] int ttlSeconds,
        [Description("Enable stale-while-revalidate.")] bool staleWhileRevalidate = true,
        [Description("Optional idempotency key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.PatchCachePolicyAsync(service, ttlSeconds, staleWhileRevalidate, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "create_grafana_annotation", Title = "Create Grafana Annotation", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Annotate incident timeline in Grafana Cloud (Tier 1 reversible).")]
    public static Task<CallToolResult> CreateGrafanaAnnotation(
        RuntimeOpsClient client,
        [Description("Annotation text.")] string text,
        [Description("Optional annotation tags.")] string[]? tags = null,
        [Description("Optional Unix epoch milliseconds timestamp.")] long? timeEpochMs = null,
        [Description("Optional idempotency key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.CreateGrafanaAnnotationAsync(text, tags, timeEpochMs, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "rollback_release", Title = "Rollback Release", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = true)]
    [Description("Roll back sentinelops-checkout to a prior known-good release tag (Tier 2 prod mutation).")]
    public static Task<CallToolResult> RollbackRelease(
        RuntimeOpsClient client,
        [Description("Target known-good release version (e.g. v2.3.7).")] string targetVersion,
        [Description("Reason for rollback.")] string? reason = null,
        [Description("Actor performing rollback.")] string? deployedBy = null,
        [Description("Idempotency key forwarded as X-Idempotency-Key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.RollbackReleaseAsync(targetVersion, reason, deployedBy, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "deploy_release", Title = "Deploy Release", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = true)]
    [Description("Deploy a specified release tag to sentinelops-checkout (Tier 2 prod mutation).")]
    public static Task<CallToolResult> DeployRelease(
        RuntimeOpsClient client,
        [Description("Release version tag (e.g. v2.3.7 or v2.3.8).")] string releaseVersion,
        [Description("Optional commit SHA.")] string? commitSha = null,
        [Description("Deployment notes.")] string? notes = null,
        [Description("Actor performing deploy.")] string? deployedBy = null,
        [Description("Idempotency key forwarded as X-Idempotency-Key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.DeployReleaseAsync(releaseVersion, commitSha, notes, deployedBy, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "set_feature_flag", Title = "Set Feature Flag", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = true)]
    [Description("Toggle a production feature flag on sentinelops-checkout (Tier 2 prod mutation).")]
    public static Task<CallToolResult> SetFeatureFlag(
        RuntimeOpsClient client,
        [Description("Feature flag key.")] string flagKey,
        [Description("Whether the flag is enabled.")] bool enabled,
        [Description("Rollout percentage (0-100).")] int rolloutPct = 100,
        [Description("Actor updating flag.")] string? updatedBy = null,
        [Description("Idempotency key forwarded as X-Idempotency-Key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.SetFeatureFlagAsync(flagKey, enabled, rolloutPct, updatedBy, idempotencyKey, cancellationToken);

    [McpServerTool(Name = "restart_service_pool", Title = "Restart Service Pool", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = true)]
    [Description("Recycle sentinelops-checkout connection/worker pool (Tier 2 prod mutation).")]
    public static Task<CallToolResult> RestartServicePool(
        RuntimeOpsClient client,
        [Description("Reason for pool recycle.")] string? reason = null,
        [Description("Actor requesting recycle.")] string? requestedBy = null,
        [Description("Idempotency key forwarded as X-Idempotency-Key.")] string? idempotencyKey = null,
        CancellationToken cancellationToken = default) =>
        client.RestartServicePoolAsync(reason, requestedBy, idempotencyKey, cancellationToken);
}

[McpServerToolType]
public static class SkillsTools
{
    [McpServerTool(Name = "list_skills", Title = "List Skills", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("List available operational SKILL.md playbooks scoped by tenant, role, and agent isolation key.")]
    public static Task<CallToolResult> ListSkills(
        SkillsRegistryClient client,
        [Description("Optional tenant identifier for cache isolation.")] string? tenantId = null,
        [Description("Optional role identifier for cache isolation.")] string? role = null,
        [Description("Optional agent identifier for cache isolation.")] string? agentId = null,
        CancellationToken cancellationToken = default) =>
        client.ListSkillsAsync(tenantId, role, agentId, cancellationToken);

    [McpServerTool(Name = "get_skill_playbook", Title = "Get Skill Playbook", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Retrieve a specific SKILL.md operational playbook by name.")]
    public static Task<CallToolResult> GetSkillPlaybook(
        SkillsRegistryClient client,
        [Description("Skill directory/frontmatter name (e.g. deploy-regression-rollback).")] string skillName,
        [Description("Optional tenant identifier for cache isolation.")] string? tenantId = null,
        [Description("Optional role identifier for cache isolation.")] string? role = null,
        [Description("Optional agent identifier for cache isolation.")] string? agentId = null,
        CancellationToken cancellationToken = default) =>
        client.GetSkillPlaybookAsync(skillName, tenantId, role, agentId, cancellationToken);
}

[McpServerToolType]
public static class CommsTools
{
    [McpServerTool(Name = "post_incident_update", Title = "Post Incident Update", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Post an incident status update message to Slack (Tier 1 reversible).")]
    public static Task<CallToolResult> PostIncidentUpdate(
        CommsClient client,
        [Description("Incident identifier (e.g. INC-2041).")] string incidentId,
        [Description("Status update summary text.")] string summary,
        [Description("Optional severity (info, warning, critical).")] string? severity = null,
        [Description("Optional Slack channel ID override.")] string? channelId = null,
        [Description("Optional Slack thread timestamp.")] string? threadTs = null,
        CancellationToken cancellationToken = default) =>
        client.PostIncidentUpdateAsync(incidentId, summary, severity, channelId, threadTs, cancellationToken);

    [McpServerTool(Name = "post_approval_card", Title = "Post Approval Card", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = true)]
    [Description("Post a Slack Block Kit Tier 2 approval card containing payloadSha256 digest prefix.")]
    public static Task<CallToolResult> PostApprovalCard(
        CommsClient client,
        [Description("Incident identifier.")] string incidentId,
        [Description("Remediation action identifier.")] string actionId,
        [Description("Tool name requiring approval.")] string toolName,
        [Description("Target resource (e.g. sentinelops-checkout).")] string target,
        [Description("Blast radius summary.")] string blastRadiusSummary,
        [Description("Canonical payload SHA-256 hex digest.")] string payloadSha256,
        [Description("Optional Slack channel ID override.")] string? channelId = null,
        [Description("Optional Slack thread timestamp.")] string? threadTs = null,
        CancellationToken cancellationToken = default) =>
        client.PostApprovalCardAsync(incidentId, actionId, toolName, target, blastRadiusSummary, payloadSha256, channelId, threadTs, cancellationToken);
}
