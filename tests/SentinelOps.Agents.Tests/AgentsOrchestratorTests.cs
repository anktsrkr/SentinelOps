using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;
using SentinelOps.Host.Agents;
using SentinelOps.Policy;
using SentinelOps.Storage;
using Xunit;

namespace SentinelOps.Agents.Tests;

public sealed class AgentsOrchestratorTests
{
    private sealed class FakeChatClient(Func<string, string> respond) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            CancellationToken cancellationToken = default)
        {
            var prompt = string.Join("\n", messages.Select(m => m.Text));
            var reply = respond(prompt);
            return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, reply))
            {
                ModelId = "fake-gemma-4",
                Usage = new UsageDetails { InputTokenCount = 40, OutputTokenCount = 20, TotalTokenCount = 60 }
            });
        }

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            var resp = await GetResponseAsync(messages, options, cancellationToken).ConfigureAwait(false);
            yield return new ChatResponseUpdate(ChatRole.Assistant, resp.Text);
        }

        public object? GetService(Type serviceType, object? serviceKey = null) =>
            serviceKey is null && serviceType.IsInstanceOfType(this) ? this : null;

        public void Dispose() { }
    }

    private sealed class StubMcpHttpHandler : HttpMessageHandler
    {
        public List<string> CalledTools { get; } = [];
        public bool ReturnHealthy { get; set; } = true;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Delete || request.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
            }

            var body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : "{}";

            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            var method = root.TryGetProperty("method", out var m) ? m.GetString() : null;
            var idNode = root.TryGetProperty("id", out var id) ? JsonNode.Parse(id.GetRawText()) : null;

            if (method == "notifications/initialized")
            {
                return new HttpResponseMessage(HttpStatusCode.Accepted);
            }

            if (method == "initialize")
            {
                var initResp = new JsonObject
                {
                    ["jsonrpc"] = "2.0",
                    ["id"] = idNode,
                    ["result"] = new JsonObject
                    {
                        ["protocolVersion"] = "2025-11-25",
                        ["capabilities"] = new JsonObject { ["tools"] = new JsonObject() },
                        ["serverInfo"] = new JsonObject { ["name"] = "stub-mcp", ["version"] = "1.0.0" }
                    }
                };
                return JsonResponse(initResp.ToJsonString());
            }

            if (method == "tools/call")
            {
                var toolName = root.GetProperty("params").GetProperty("name").GetString() ?? "";
                CalledTools.Add(toolName);

                var textPayload = toolName switch
                {
                    "get_service_health" => JsonSerializer.Serialize(new
                    {
                        errorRatePct = ReturnHealthy ? 0.05 : 18.5,
                        p95LatencyMs = ReturnHealthy ? 42.0 : 1900.0
                    }),
                    "rollback_release" => JsonSerializer.Serialize(new { status = "rolled_back", releaseVersion = "v2.3.7" }),
                    _ => JsonSerializer.Serialize(new { ok = true, tool = toolName })
                };

                var callResp = new JsonObject
                {
                    ["jsonrpc"] = "2.0",
                    ["id"] = idNode,
                    ["result"] = new JsonObject
                    {
                        ["content"] = new JsonArray
                        {
                            new JsonObject { ["type"] = "text", ["text"] = textPayload }
                        },
                        ["isError"] = false
                    }
                };
                return JsonResponse(callResp.ToJsonString());
            }

            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }

        private static HttpResponseMessage JsonResponse(string json) =>
            new(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
    }

    private sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    [Fact]
    public async Task BadDeployFlowBlocksTier2ForApprovalRejectsTamperAndResolvesAfterValidApproval()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("agents-test-1");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SENTINELOPS_JWKS_JSON"] = jwks,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = pem,
                ["SENTINELOPS_JWT_KEY_ID"] = kid,
                ["MCP_BASE_URL"] = "https://mcp.stub.local",
                ["AGENTS_SOAK_SECONDS"] = "0",
                ["SKILLS_DIRECTORY"] = Path.Combine(AppContext.BaseDirectory, "skills")
            })
            .Build();

        var options = new AgentsHostOptions(config);
        using var authState = new AgentsAuthState(options);
        var catalog = new AgentCardCatalog(options, authState);
        var stubMcp = new StubMcpHttpHandler();
        var factory = new StubHttpClientFactory(stubMcp);
        var gateway = new McpToolGateway(factory, options, authState, NullLogger<McpToolGateway>.Instance);
        var bus = new InProcessIncidentEventBus();
        var chat = new FakeChatClient(p => $"Synthesized: {p.Split('\n').FirstOrDefault()}");

        var orchestrator = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            bus,
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: chat);

        var now = DateTimeOffset.UtcNow;
        var initial = new IncidentRecord(
            Id: "INC-TEST-001",
            Title: "Checkout 5xx Spike after Release v2.3.8",
            Status: IncidentStatus.AlertReceived,
            Category: IncidentCategory.Unknown,
            Severity: ContractValues.Severity.Critical,
            ServiceName: "sentinelops-checkout",
            StartedAt: now,
            TokensUsed: 0,
            TokenBudget: 12000,
            Alert: new AlertEnvelope(
                "fp-bad-deploy-1",
                "sentinelops-checkout",
                ContractValues.Severity.Critical,
                "DivideByZeroException in TaxCalculator.cs:14 after v2.3.8 deploy",
                now,
                "trace-abc",
                new Dictionary<string, string> { ["scenario"] = "bad-deploy" }),
            DagNodes: [],
            DagEdges: [],
            Timeline: [],
            ScenarioId: "bad-deploy");

        // Run alert -> must pause at Tier 2 approval gate, MUST NOT execute rollback_release yet.
        var runResult = await orchestrator.RunAlertAsync(initial);
        Assert.True(runResult.Accepted);
        Assert.Equal(IncidentStatus.AwaitingApproval, runResult.Incident.Status);
        Assert.NotNull(runResult.Incident.Approval);
        Assert.Equal("rollback_release", runResult.Incident.Approval!.Action.ToolName);
        Assert.DoesNotContain("rollback_release", stubMcp.CalledTools);
        Assert.Contains(runResult.AuditEntries, a => a.ToolName == "rollback_release" && a.Verdict == PolicyVerdict.BlockForApproval);
        Assert.True(runResult.Incident.TokensUsed > 0);

        // Tampered digest MUST be rejected fail-closed.
        var badDigest = runResult.Incident.Approval.PayloadSha256[..^1] +
                        (runResult.Incident.Approval.PayloadSha256.EndsWith('a') ? "b" : "a");
        var tamperedDecision = new ApprovalDecision(
            runResult.Incident.Approval.Id,
            runResult.Incident.Id,
            Approved: true,
            PayloadSha256: badDigest,
            Actor: "alice",
            Channel: ContractValues.DecisionChannel.Dashboard,
            DecidedAt: DateTimeOffset.UtcNow);
        var tamperedResult = await orchestrator.ResumeAfterApprovalAsync(runResult.Incident, tamperedDecision);
        Assert.False(tamperedResult.Accepted);
        Assert.Contains("mismatch", tamperedResult.Error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("rollback_release", stubMcp.CalledTools);

        // Matching digest MUST execute rollback_release, verify SLO soak, and resolve incident.
        var validDecision = tamperedDecision with { PayloadSha256 = runResult.Incident.Approval.PayloadSha256 };
        var resumeResult = await orchestrator.ResumeAfterApprovalAsync(runResult.Incident, validDecision);
        Assert.True(resumeResult.Accepted);
        Assert.Equal(IncidentStatus.Resolved, resumeResult.Incident.Status);
        Assert.Contains("rollback_release", stubMcp.CalledTools);
        Assert.Contains("get_service_health", stubMcp.CalledTools);
        Assert.True(resumeResult.Incident.Verification?.SloRecovered);
        Assert.NotNull(resumeResult.Incident.Verification?.PostmortemMarkdown);
    }

    [Fact]
    public async Task AgentCardsAreSignedWithEs256AndVerifiedEvenUnderManagedFallback()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("card-managed-kid");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SENTINELOPS_JWKS_JSON"] = jwks,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = pem,
                ["SENTINELOPS_JWT_KEY_ID"] = kid
            })
            .Build();

        var options = new AgentsHostOptions(config);
        using var authState = new AgentsAuthState(options);
        var catalog = new AgentCardCatalog(options, authState);
        var statuses = catalog.GetStatuses(options);

        Assert.Equal(5, statuses.Count);
        Assert.All(statuses, s =>
        {
            Assert.True(s.Verified);
            Assert.Equal("ES256", s.SignatureAlg);
            Assert.Equal(kid, s.KeyId);
        });

        Assert.True(catalog.TryGetCard("triage", out var triageCard));
        var verify = await authState.TrustedKeyRing!.VerifyAgentCardAsync(triageCard);
        Assert.True(verify.IsVerified);
    }

    [Fact]
    public async Task OfficialOpenAiSdkChatClientUsesConfiguredEndpointModelAndMaxOutputTokens()
    {
        string? capturedBody = null;
        string? capturedUri = null;
        var handler = new CallbackHttpHandler(async (req, ct) =>
        {
            capturedUri = req.RequestUri?.ToString();
            capturedBody = await req.Content!.ReadAsStringAsync(ct).ConfigureAwait(false);
            var json = """
                {
                  "id": "chatcmpl-test",
                  "object": "chat.completion",
                  "created": 1700000000,
                  "model": "@cf/google/gemma-4-26b-a4b-it",
                  "choices": [
                    { "index": 0, "message": { "role": "assistant", "content": "Root cause confirmed." }, "finish_reason": "stop" }
                  ],
                  "usage": { "prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150 }
                }
                """;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        });

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["OPENAI_API_KEY"] = "test-key",
                ["OPENAI_BASE_URL"] = "https://api.cloudflare.com/client/v4/accounts/acct/ai/v1",
                ["OPENAI_MODEL"] = "@cf/google/gemma-4-26b-a4b-it"
            })
            .Build();

        var options = new AgentsHostOptions(config);
        var client = OpenAiChatClientFactory.Create(options, new HttpClient(handler));
        var resp = await client.GetResponseAsync(
            [new ChatMessage(ChatRole.User, "Diagnose.")],
            new ChatOptions { MaxOutputTokens = options.OpenAiMaxTokens });

        Assert.Equal("Root cause confirmed.", resp.Text);
        Assert.Equal(150, resp.Usage?.TotalTokenCount);
        Assert.Contains("api.cloudflare.com", capturedUri, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(capturedBody);
        using var doc = JsonDocument.Parse(capturedBody!);
        Assert.Equal("@cf/google/gemma-4-26b-a4b-it", doc.RootElement.GetProperty("model").GetString());
        Assert.True(
            doc.RootElement.TryGetProperty("max_completion_tokens", out var mct) && mct.GetInt32() >= 2048 ||
            doc.RootElement.TryGetProperty("max_tokens", out var mt) && mt.GetInt32() >= 2048);
    }

    private sealed class ThrowingChatClient(Exception ex) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            CancellationToken cancellationToken = default) => Task.FromException<ChatResponse>(ex);

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.CompletedTask;
            throw ex;
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }

        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }

    [Fact]
    public async Task TriageFallsBackCleanlyWhenLlmThrowsJsonExceptionInsteadOfStallingAtAlertReceived()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("agents-fallback-1");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SENTINELOPS_JWKS_JSON"] = jwks,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = pem,
                ["SENTINELOPS_JWT_KEY_ID"] = kid,
                ["MCP_BASE_URL"] = "https://mcp.stub.local",
                ["AGENTS_SOAK_SECONDS"] = "0",
                ["SKILLS_DIRECTORY"] = Path.Combine(AppContext.BaseDirectory, "skills")
            })
            .Build();

        var options = new AgentsHostOptions(config);
        using var authState = new AgentsAuthState(options);
        var catalog = new AgentCardCatalog(options, authState);
        var stubMcp = new StubMcpHttpHandler();
        var gateway = new McpToolGateway(new StubHttpClientFactory(stubMcp), options, authState, NullLogger<McpToolGateway>.Instance);
        var orchestrator = new IncidentOrchestrator(
            options, gateway, catalog, new InProcessIncidentEventBus(), NullLogger<IncidentOrchestrator>.Instance,
            chatClient: new ThrowingChatClient(new JsonException("Unexpected response shape from provider.")));

        var now = DateTimeOffset.UtcNow;
        var initial = new IncidentRecord(
            Id: "INC-FALLBACK-001",
            Title: "Checkout 5xx Spike after Release v2.3.8",
            Status: IncidentStatus.AlertReceived,
            Category: IncidentCategory.DeployRegression,
            Severity: ContractValues.Severity.Critical,
            ServiceName: "sentinelops-checkout",
            StartedAt: now,
            TokensUsed: 0,
            TokenBudget: 12000,
            Alert: new AlertEnvelope("fp-fb", "sentinelops-checkout", ContractValues.Severity.Critical,
                "DivideByZeroException in TaxCalculator.cs:14", now, "trace-fb", new Dictionary<string, string>()),
            DagNodes: [], DagEdges: [], Timeline: [], ScenarioId: "bad-deploy");

        var result = await orchestrator.RunAlertAsync(initial);
        Assert.True(result.Accepted);
        Assert.Equal(IncidentStatus.AwaitingApproval, result.Incident.Status);
        Assert.NotNull(result.Incident.Approval);
        Assert.Contains(result.Incident.Timeline, e =>
            e.Type == ContractValues.SseEventType.A2AMessage &&
            e.Payload.TryGetValue("llmStatus", out var s) &&
            s.GetString()?.StartsWith("fallback:JsonException", StringComparison.Ordinal) == true);
    }

    private sealed class CallbackHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            fn(request, cancellationToken);
    }
}
