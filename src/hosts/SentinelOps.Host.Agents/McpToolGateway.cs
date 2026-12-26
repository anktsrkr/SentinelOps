using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentHooks;
using Microsoft.Agents.AI.Mcp;
using Microsoft.Extensions.AI;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using SentinelOps.Contracts;
using SentinelOps.Policy;

namespace SentinelOps.Host.Agents;

public sealed record McpToolOutcome(
    bool Succeeded,
    bool BlockedForApproval,
    string Content,
    long LatencyMs,
    string? PayloadSha256 = null,
    string? Error = null);

/// <summary>
/// Connects to the 5 remote SentinelOps Streamable HTTP MCP servers via official
/// <see cref="McpClient.CreateAsync"/> + <see cref="HttpClientTransport"/> +
/// <see cref="McpClientTaskExtensions.ListAgentToolsWithTasksAsync"/> (<see cref="AIFunction"/>)
/// with minted ES256 JWTs, enforcing <see cref="SentinelOpsPolicyInterceptor"/> on every call.
/// </summary>
public sealed class McpToolGateway
{
    public const string HttpClientName = "sentinelops-mcp-client";

    private static readonly IReadOnlyDictionary<string, string> ServerRouteMap =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["mcp-observability"] = "observability",
            ["mcp-github"] = "github",
            ["mcp-runtime-ops"] = "runtime-ops",
            ["mcp-skills-registry"] = "skills",
            ["mcp-comms"] = "comms"
        };

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly AgentsHostOptions _options;
    private readonly AgentsAuthState _authState;
    private readonly ILogger<McpToolGateway> _logger;

    public McpToolGateway(
        IHttpClientFactory httpClientFactory,
        AgentsHostOptions options,
        AgentsAuthState authState,
        ILogger<McpToolGateway> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
        _authState = authState;
        _logger = logger;
    }

    /// <summary>
    /// Evaluates <see cref="SentinelOpsPolicyInterceptor"/> <c>PreToolCall</c>, invokes the remote MCP server
    /// only when allowed (Tier 0/1), scrubs tool outputs through <c>PostToolCall</c>, and emits audit entries.
    /// Tier 2 tools are strictly blocked with <see cref="PolicyVerdict.BlockForApproval"/> and a canonical SHA-256 digest.
    /// </summary>
    public async Task<McpToolOutcome> CallToolGuardedAsync(
        string incidentId,
        string agentId,
        string mcpServer,
        string toolName,
        IReadOnlyDictionary<string, object?> arguments,
        SentinelOpsPolicyInterceptor interceptor,
        CancellationToken cancellationToken = default)
    {
        var argsJson = JsonSerializer.Serialize(arguments, SentinelOpsJson.DefaultOptions);
        var callId = $"call-{Guid.NewGuid():N}"[..16];

        var argsNode = JsonNode.Parse(argsJson) as JsonObject ?? new JsonObject();
        var ctxBuilder = new AgentContextBuilder(agentId, "maf", incidentId);
        var preContext = ctxBuilder.PreToolCall(callId, toolName, argsNode);

        var preVerdict = await interceptor.InterceptAsync(preContext, cancellationToken).ConfigureAwait(false);
        if (preVerdict.Decision == Decision.Deny)
        {
            var isApproval = string.Equals(preVerdict.Reason, "tier2_approval_required", StringComparison.Ordinal);
            var digest = preVerdict.Approval?["payloadSha256"]?.GetValue<string>();
            return new McpToolOutcome(
                Succeeded: false,
                BlockedForApproval: isApproval,
                Content: preVerdict.Message ?? "Blocked by policy interceptor.",
                LatencyMs: 0,
                PayloadSha256: digest,
                Error: preVerdict.Reason);
        }

        return await InvokeViaMcpAIFunctionAsync(incidentId, agentId, mcpServer, toolName, arguments, argsJson, callId, interceptor, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Executes a Tier 2 mutation ONLY after verifying that the human-approved digest matches the canonical
    /// payload digest in constant time (<see cref="PayloadDigest.VerifyConstantTime"/>).
    /// </summary>
    public async Task<McpToolOutcome> ExecuteApprovedTier2Async(
        string mcpServer,
        string toolName,
        string argumentsJson,
        string expectedPayloadSha256,
        string providedPayloadSha256,
        SentinelOpsPolicyInterceptor interceptor,
        CancellationToken cancellationToken = default)
    {
        var recomputed = PayloadDigest.Compute(
            toolName,
            argumentsJson,
            _options.TargetServiceName,
            _options.TargetEnvironment);

        if (!PayloadDigest.VerifyConstantTime(expectedPayloadSha256, providedPayloadSha256) ||
            !PayloadDigest.VerifyConstantTime(expectedPayloadSha256, recomputed))
        {
            return new McpToolOutcome(
                Succeeded: false,
                BlockedForApproval: true,
                Content: "SHA-256 payload digest verification failed; execution blocked fail-closed.",
                LatencyMs: 0,
                PayloadSha256: recomputed,
                Error: "digest_mismatch");
        }

        var argsDict = DeserializeArgs(argumentsJson);
        var callId = $"apr-{Guid.NewGuid():N}"[..16];
        return await InvokeViaMcpAIFunctionAsync("approved", "a2a-remediation", mcpServer, toolName, argsDict, argumentsJson, callId, interceptor, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<McpToolOutcome> InvokeViaMcpAIFunctionAsync(
        string incidentId,
        string agentId,
        string mcpServer,
        string toolName,
        IReadOnlyDictionary<string, object?> arguments,
        string argsJson,
        string callId,
        SentinelOpsPolicyInterceptor interceptor,
        CancellationToken cancellationToken)
    {
        if (!ServerRouteMap.TryGetValue(mcpServer, out var routeSegment))
        {
            return new McpToolOutcome(false, false, $"Unknown MCP server '{mcpServer}'.", 0, Error: "unknown_mcp_server");
        }

        var bearer = _authState.MintMcpBearerToken();
        if (string.IsNullOrWhiteSpace(bearer))
        {
            return new McpToolOutcome(false, false, "ES256 signing key is not configured for outbound MCP calls.", 0, Error: "signing_unconfigured");
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var httpClient = _httpClientFactory.CreateClient(HttpClientName);
            httpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearer);

            var transportOptions = new HttpClientTransportOptions
            {
                Endpoint = new Uri($"{_options.McpBaseUrl}/mcp/{routeSegment}"),
                Name = mcpServer,
                TransportMode = HttpTransportMode.StreamableHttp
            };

            await using var transport = new HttpClientTransport(transportOptions, httpClient, ownsHttpClient: false);
            await using var mcpClient = await McpClient.CreateAsync(transport, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            // Use official Microsoft.Agents.AI.Mcp AIFunction wrapper when tools/list is served,
            // falling back directly to McpClient.CallToolAsync only if server doesn't advertise tools/list.
            IReadOnlyList<AIFunction> agentTools = [];
            try
            {
                agentTools = await mcpClient.ListAgentToolsWithTasksAsync(cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Proceed to direct CallToolAsync on minimal stubs without tools/list.
            }

            string rawText;
            var isError = false;
            var fn = agentTools.FirstOrDefault(t => string.Equals(t.Name, toolName, StringComparison.OrdinalIgnoreCase));
            if (fn is not null)
            {
                var fnArgs = new Dictionary<string, object?>(arguments, StringComparer.Ordinal);
                var fnResult = await fn.InvokeAsync(new AIFunctionArguments(fnArgs), cancellationToken)
                    .ConfigureAwait(false);
                rawText = ExtractToolResultText(fnResult, ref isError);
                rawText = UnwrapToolResultEnvelope(rawText, ref isError);
            }
            else
            {
                var result = await mcpClient.CallToolAsync(toolName, arguments, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                isError = result.IsError == true;
                rawText = result.Content?
                    .OfType<ModelContextProtocol.Protocol.TextContentBlock>()
                    .Select(b => b.Text)
                    .FirstOrDefault() ?? "{}";
            }

            sw.Stop();
            var ctxBuilder = new AgentContextBuilder(agentId, "maf", incidentId);
            var postContext = ctxBuilder.PostToolCall(
                callId,
                toolName,
                JsonNode.Parse(argsJson) as JsonObject ?? new JsonObject(),
                JsonValue.Create(rawText),
                isError: isError,
                durationMs: sw.ElapsedMilliseconds);

            var postVerdict = await interceptor.InterceptAsync(postContext, cancellationToken).ConfigureAwait(false);
            var finalText = postVerdict.Decision == Decision.Transform && postVerdict.Transform?.Value is { } transformed
                ? (transformed is JsonValue jv && jv.TryGetValue<string>(out var ts) ? ts : transformed.ToJsonString())
                : SecretScrubber.Scrub(rawText);

            return new McpToolOutcome(
                Succeeded: !isError,
                BlockedForApproval: false,
                Content: finalText,
                LatencyMs: sw.ElapsedMilliseconds,
                Error: isError ? "mcp_tool_error" : null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            sw.Stop();
            _logger.LogWarning("MCP call {Server}.{Tool} failed ({ErrorType}).", mcpServer, toolName, ex.GetType().Name);
            return new McpToolOutcome(
                Succeeded: false,
                BlockedForApproval: false,
                Content: SecretScrubber.Scrub($"MCP call failed: {ex.GetType().Name}"),
                LatencyMs: sw.ElapsedMilliseconds,
                Error: ex.GetType().Name);
        }
    }

    /// <summary>
    /// Extracts text content from objects returned by <c>Microsoft.Agents.AI.Mcp</c>'s
    /// <c>TaskAwareMcpClientAIFunction</c> (which projects <see cref="CallToolResult"/> into
    /// <see cref="AIContent"/>, <see cref="AIContent"/>[], or a serialized <see cref="CallToolResult"/> <see cref="JsonElement"/>).
    /// </summary>
    public static string ExtractToolResultText(object? fnResult, ref bool isError)
    {
        switch (fnResult)
        {
            case null:
                return "{}";
            case string s:
                return s;
            case TextContent tc:
                return tc.Text ?? "{}";
            case CallToolResult ctr:
                if (ctr.IsError == true)
                {
                    isError = true;
                }
                return ctr.Content?
                    .OfType<TextContentBlock>()
                    .Select(b => b.Text)
                    .FirstOrDefault() ?? "{}";
            case IEnumerable<AIContent> contents:
            {
                var texts = contents
                    .OfType<TextContent>()
                    .Select(t => t.Text)
                    .Where(t => !string.IsNullOrEmpty(t))
                    .ToArray();
                return texts.Length switch
                {
                    0 => "{}",
                    1 => texts[0]!,
                    _ => string.Join("\n", texts)
                };
            }
            case JsonElement je:
                return je.GetRawText();
            default:
                return JsonSerializer.Serialize(fnResult, SentinelOpsJson.DefaultOptions);
        }
    }

    public static string UnwrapToolResultEnvelope(string rawText, ref bool isError)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return "{}";
        }

        var current = rawText;
        for (var depth = 0; depth < 3; depth++)
        {
            var next = UnwrapSingleEnvelopeLayer(current, ref isError);
            if (next is null || string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }
            current = next;
        }

        return current;
    }

    private static string? UnwrapSingleEnvelopeLayer(string rawText, ref bool isError)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawText);
            var root = doc.RootElement;

            if (root.ValueKind == JsonValueKind.Object)
            {
                if (root.TryGetProperty("isError", out var errProp) && errProp.ValueKind == JsonValueKind.True)
                {
                    isError = true;
                }

                // MCP CallToolResult envelope: { "content": [{ "type": "text", "text": "..." }], "isError": bool? }
                if (root.TryGetProperty("content", out var contentProp) &&
                    contentProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var block in contentProp.EnumerateArray())
                    {
                        if (TryExtractTextBlock(block, out var blockText))
                        {
                            return blockText;
                        }
                    }
                }

                // Polymorphic Microsoft.Extensions.AI TextContent envelope: { "$type": "text", "text": "..." }
                if (TryExtractTextBlock(root, out var textContent, requireDollarType: true))
                {
                    return textContent;
                }
            }
            else if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() > 0)
            {
                // Polymorphic AIContent[] envelope: [{ "$type": "text", "text": "..." }, ...]
                var texts = new List<string>();
                foreach (var item in root.EnumerateArray())
                {
                    if (!TryExtractTextBlock(item, out var itemText, requireDollarType: true))
                    {
                        return null;
                    }
                    texts.Add(itemText);
                }

                return texts.Count switch
                {
                    0 => null,
                    1 => texts[0],
                    _ => string.Join("\n", texts)
                };
            }
        }
        catch (JsonException)
        {
            // Keep rawText unchanged when payload is plain text.
        }

        return null;
    }

    private static bool TryExtractTextBlock(JsonElement element, out string text, bool requireDollarType = false)
    {
        text = string.Empty;
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var isTextType =
            (element.TryGetProperty("$type", out var dollarTypeProp) &&
             dollarTypeProp.ValueKind == JsonValueKind.String &&
             string.Equals(dollarTypeProp.GetString(), "text", StringComparison.OrdinalIgnoreCase)) ||
            (!requireDollarType &&
             element.TryGetProperty("type", out var typeProp) &&
             typeProp.ValueKind == JsonValueKind.String &&
             string.Equals(typeProp.GetString(), "text", StringComparison.OrdinalIgnoreCase));

        if (!isTextType ||
            !element.TryGetProperty("text", out var textProp) ||
            textProp.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        text = textProp.GetString() ?? "{}";
        return true;
    }

    private static Dictionary<string, object?> DeserializeArgs(string json)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(json))
        {
            return result;
        }

        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return result;
        }

        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            result[prop.Name] = prop.Value.ValueKind switch
            {
                JsonValueKind.String => prop.Value.GetString(),
                JsonValueKind.Number => prop.Value.TryGetInt64(out var l) ? l : prop.Value.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null => null,
                _ => prop.Value.GetRawText()
            };
        }
        return result;
    }
}
