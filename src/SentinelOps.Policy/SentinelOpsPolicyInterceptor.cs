using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentHooks;
using Microsoft.Agents.AI;
using Microsoft.Agents.AI.AgentHooks;
using Microsoft.Extensions.AI;
using SentinelOps.Contracts;

namespace SentinelOps.Policy;

public sealed record PolicyInterceptorOptions(
    string IncidentId,
    string AgentId,
    string Target = "sentinelops-checkout",
    string Environment = "prod",
    ToolRiskCatalog? Catalog = null,
    Func<PolicyAuditEntry, ValueTask>? AuditSink = null,
    Func<string, bool>? OutputValidator = null);

/// <summary>
/// Fail-closed AGENT-HOOKS-0.1 interceptor enforcing:
/// <list type="bullet">
///   <item><description><c>pre_tool_call</c>: explicit allow-list, per-incident caps, blocks direct Tier 2 execution with structured approval proposal.</description></item>
///   <item><description><c>post_tool_call</c>: scrubs secrets from tool outputs via transform verdict and emits <see cref="PolicyAuditEntry"/>.</description></item>
///   <item><description><c>output</c>: validates structured DTO JSON before persistence.</description></item>
/// </list>
/// </summary>
public sealed class SentinelOpsPolicyInterceptor(PolicyInterceptorOptions options) : IInterceptor
{
    private readonly ToolRiskCatalog _catalog = options.Catalog ?? ToolRiskCatalog.Default;
    private readonly ConcurrentDictionary<string, int> _callCounts = new(StringComparer.OrdinalIgnoreCase);

    public async ValueTask<Verdict> InterceptAsync(AgentContext context, CancellationToken ct)
    {
        return context.InterceptionPoint switch
        {
            InterceptionPoint.PreToolCall => await HandlePreToolCallAsync(context, ct).ConfigureAwait(false),
            InterceptionPoint.PostToolCall => await HandlePostToolCallAsync(context, ct).ConfigureAwait(false),
            InterceptionPoint.Output => HandleOutput(context),
            _ => AllowVerdict("point_allowed")
        };
    }

    private async ValueTask<Verdict> HandlePreToolCallAsync(AgentContext context, CancellationToken ct)
    {
        var toolCall = context.Json["tool_call"] as JsonObject;
        var toolName = toolCall?["name"]?.GetValue<string>() ?? string.Empty;
        var callId = toolCall?["id"]?.GetValue<string>() ?? Guid.NewGuid().ToString("N");
        var argsJson = toolCall?["args"]?.ToJsonString() ?? "{}";
        var scrubbedArgs = SecretScrubber.Scrub(argsJson);

        if (!_catalog.TryResolveByToolName(toolName, out var policy))
        {
            await EmitAuditAsync(
                mcpServer: "unknown",
                toolName: toolName,
                tier: RiskTier.Tier2ProdMutation,
                verdict: PolicyVerdict.DenyUnknownTool,
                argsRedactedJson: scrubbedArgs,
                idempotencyKey: callId,
                latencyMs: 0).ConfigureAwait(false);

            return Verdict.Deny(
                reason: "unknown_tool_denied",
                message: $"Tool '{toolName}' is not in the SentinelOps allow-list.");
        }

        var count = _callCounts.AddOrUpdate(policy.ToolName, 1, (_, current) => current + 1);
        if (count > policy.MaxCallsPerIncident)
        {
            await EmitAuditAsync(
                policy.McpServer,
                policy.ToolName,
                policy.Tier,
                PolicyVerdict.DenyBudget,
                scrubbedArgs,
                callId,
                latencyMs: 0).ConfigureAwait(false);

            return Verdict.Deny(
                reason: "tool_budget_exceeded",
                message: $"Tool '{policy.ToolName}' exceeded per-incident cap of {policy.MaxCallsPerIncident}.");
        }

        if (policy.Tier == RiskTier.Tier2ProdMutation)
        {
            var digest = PayloadDigest.Compute(policy.ToolName, argsJson, options.Target, options.Environment);
            await EmitAuditAsync(
                policy.McpServer,
                policy.ToolName,
                policy.Tier,
                PolicyVerdict.BlockForApproval,
                scrubbedArgs,
                callId,
                latencyMs: 0).ConfigureAwait(false);

            var approvalMeta = new JsonObject
            {
                ["incidentId"] = options.IncidentId,
                ["mcpServer"] = policy.McpServer,
                ["toolName"] = policy.ToolName,
                ["tier"] = (int)policy.Tier,
                ["target"] = options.Target,
                ["env"] = options.Environment,
                ["payloadSha256"] = digest,
                ["idempotencyKey"] = callId
            };

            return new Verdict(
                Decision: Decision.Deny,
                Reason: "tier2_approval_required",
                Message: $"Tier 2 mutation '{policy.ToolName}' requires human approval (sha256={digest[..12]}...).",
                Warnings: null,
                Approval: approvalMeta,
                Transform: null,
                Evidence: null,
                ResultLabels: null);
        }

        return AllowVerdict("allowlisted_tier0_or_tier1");
    }

    private async ValueTask<Verdict> HandlePostToolCallAsync(AgentContext context, CancellationToken ct)
    {
        var toolCall = context.Json["tool_call"] as JsonObject;
        var toolName = toolCall?["name"]?.GetValue<string>() ?? string.Empty;
        var callId = toolCall?["id"]?.GetValue<string>() ?? Guid.NewGuid().ToString("N");
        var argsJson = toolCall?["args"]?.ToJsonString() ?? "{}";
        var scrubbedArgs = SecretScrubber.Scrub(argsJson);

        var toolResult = context.Json["tool_result"] as JsonObject;
        var durationMs = (long)Math.Round(toolResult?["duration_ms"]?.GetValue<double>() ?? 0d);
        var resultValue = toolResult?["value"];

        var mcpServer = "unknown";
        var tier = RiskTier.Tier0ReadOnly;
        if (_catalog.TryResolveByToolName(toolName, out var policy))
        {
            mcpServer = policy.McpServer;
            tier = policy.Tier;
        }

        await EmitAuditAsync(
            mcpServer,
            toolName,
            tier,
            PolicyVerdict.Allow,
            scrubbedArgs,
            callId,
            durationMs).ConfigureAwait(false);

        if (resultValue is not null)
        {
            var rawText = resultValue.ToJsonString();
            var scrubbedText = SecretScrubber.Scrub(rawText);
            if (!string.Equals(rawText, scrubbedText, StringComparison.Ordinal))
            {
                JsonNode? replacement = TryParseJsonNode(scrubbedText) ?? JsonValue.Create(SecretScrubber.Scrub(resultValue.ToString()));
                return new Verdict(
                    Decision: Decision.Transform,
                    Reason: "secret_scrubbed",
                    Message: "Sensitive values were redacted from tool output.",
                    Warnings: [new Warning("output_redacted", "Sensitive values were redacted from tool output.")],
                    Approval: null,
                    Transform: new Transform("target", replacement),
                    Evidence: null,
                    ResultLabels: ["redacted"]);
            }
        }

        return AllowVerdict("post_tool_ok");
    }

    private Verdict HandleOutput(AgentContext context)
    {
        var outputObj = context.Json["output"] as JsonObject;
        var contentNode = outputObj?["content"] ?? context.Json["target"];
        if (contentNode is null)
        {
            return Verdict.Deny("empty_output", "Agent output cannot be null.");
        }

        var rawText = contentNode is JsonValue val && val.TryGetValue<string>(out var str)
            ? str
            : contentNode.ToJsonString();

        if (options.OutputValidator is not null && !options.OutputValidator(rawText))
        {
            return Verdict.Deny(
                reason: "invalid_output_dto",
                message: "Agent output failed structured DTO validation.");
        }

        var scrubbed = SecretScrubber.Scrub(rawText);
        if (!string.Equals(rawText, scrubbed, StringComparison.Ordinal))
        {
            return Verdict.Deny(
                reason: "secret_in_output",
                message: "Agent output contained unredacted secrets and was blocked fail-closed.");
        }

        return AllowVerdict("output_validated");
    }

    private async ValueTask EmitAuditAsync(
        string mcpServer,
        string toolName,
        RiskTier tier,
        PolicyVerdict verdict,
        string argsRedactedJson,
        string idempotencyKey,
        long latencyMs)
    {
        if (options.AuditSink is null)
        {
            return;
        }

        var entry = new PolicyAuditEntry(
            Id: $"aud-{Guid.NewGuid():N}",
            IncidentId: options.IncidentId,
            AgentId: options.AgentId,
            McpServer: mcpServer,
            ToolName: toolName,
            Tier: tier,
            Verdict: verdict,
            ArgsRedactedJson: argsRedactedJson,
            IdempotencyKey: idempotencyKey,
            LatencyMs: latencyMs,
            TokensUsed: 0,
            Timestamp: DateTimeOffset.UtcNow);

        await options.AuditSink(entry).ConfigureAwait(false);
    }

    private static Verdict AllowVerdict(string reason) =>
        new(Decision.Allow, reason, null, null, null, null, null, null);

    private static JsonNode? TryParseJsonNode(string json)
    {
        try
        {
            return JsonNode.Parse(json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Validates that <paramref name="json"/> parses cleanly as <typeparamref name="TDto"/>
    /// using SentinelOps canonical DTO options.
    /// </summary>
    public static bool ValidateDtoJson<TDto>(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            return JsonSerializer.Deserialize<TDto>(json, SentinelOpsJson.DefaultOptions) is not null;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

public static class GuardedAgentExtensions
{
    public static AIAgent CreateGuardedAgent(
        this IChatClient chatClient,
        PolicyInterceptorOptions policyOptions,
        ChatClientAgentOptions? agentOptions = null,
        IServiceProvider? services = null)
    {
        ArgumentNullException.ThrowIfNull(chatClient);
        ArgumentNullException.ThrowIfNull(policyOptions);

        var hooksOptions = new AgentHooksOptions([new SentinelOpsPolicyInterceptor(policyOptions)])
        {
            Mode = EnforcementMode.Enforce
        };

        return chatClient.AsAIAgentWithAgentHooks(hooksOptions, agentOptions, services);
    }
}
