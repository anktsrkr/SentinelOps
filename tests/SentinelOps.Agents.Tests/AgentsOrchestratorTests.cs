using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Agents.AI.Workflows;
using Microsoft.Agents.AI.Workflows.Checkpointing;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Protocol;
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

    private sealed class TestJsonCheckpointStore : JsonCheckpointStore
    {
        private readonly object _gate = new();
        private readonly List<(string SessionId, string CheckpointId, string? ParentId, JsonElement Value)> _items = [];

        public int CheckpointCount
        {
            get
            {
                lock (_gate)
                {
                    return _items.Count;
                }
            }
        }

        public override ValueTask<CheckpointInfo> CreateCheckpointAsync(string sessionId, JsonElement value, CheckpointInfo? parent = null)
        {
            var key = new CheckpointInfo(sessionId, Guid.NewGuid().ToString("N"));
            lock (_gate)
            {
                _items.Add((sessionId, key.CheckpointId, parent?.CheckpointId, value.Clone()));
            }
            return ValueTask.FromResult(key);
        }

        public override ValueTask<JsonElement> RetrieveCheckpointAsync(string sessionId, CheckpointInfo key)
        {
            lock (_gate)
            {
                var found = _items.FirstOrDefault(x => x.SessionId == sessionId && x.CheckpointId == key.CheckpointId);
                if (found.CheckpointId is null)
                {
                    throw new KeyNotFoundException($"Checkpoint '{key.CheckpointId}' not found for session '{sessionId}'.");
                }
                return ValueTask.FromResult(found.Value.Clone());
            }
        }

        public override ValueTask<IEnumerable<CheckpointInfo>> RetrieveIndexAsync(string sessionId, CheckpointInfo? withParent = null)
        {
            lock (_gate)
            {
                // Oldest first, newest last (MAF contract).
                var matches = _items
                    .Where(x => x.SessionId == sessionId && (withParent is null || x.ParentId == withParent.CheckpointId))
                    .Select(x => new CheckpointInfo(x.SessionId, x.CheckpointId))
                    .ToArray();
                return ValueTask.FromResult<IEnumerable<CheckpointInfo>>(matches);
            }
        }
    }

    private sealed class StubMcpHttpHandler : HttpMessageHandler
    {
        public List<string> CalledTools { get; } = [];
        public Dictionary<string, JsonElement> CapturedArgs { get; } = new(StringComparer.Ordinal);
        public bool ReturnHealthy { get; set; } = true;
        public bool FailReadRepoFile { get; set; }
        public bool ReturnMalformedHealth { get; set; }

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
                var callParams = root.GetProperty("params");
                var toolName = callParams.GetProperty("name").GetString() ?? "";
                CalledTools.Add(toolName);
                if (callParams.TryGetProperty("arguments", out var argsEl))
                {
                    CapturedArgs[toolName] = argsEl.Clone();
                }

                var textPayload = toolName switch
                {
                    "get_service_health" => ReturnMalformedHealth
                        ? JsonSerializer.Serialize(new { status = "unknown" })
                        : JsonSerializer.Serialize(new
                        {
                            errorRatePct = ReturnHealthy ? 0.05 : 18.5,
                            p95LatencyMs = ReturnHealthy ? 42.0 : 1900.0
                        }),
                    "rollback_release" => JsonSerializer.Serialize(new { status = "rolled_back", releaseVersion = "v2.3.7" }),
                    "read_repo_file" => FailReadRepoFile
                        ? JsonSerializer.Serialize(new { error = "not_found" })
                        : JsonSerializer.Serialize(new
                    {
                        repo = "anktsrkr/sentinelops-checkout-demo",
                        path = "src/CheckoutDemo/Promo/PromoEvaluator.cs",
                        content = """
                            namespace CheckoutDemo.Promo;

                            public sealed record CouponMeta(int DiscountPct);

                            public sealed record Coupon(string Code, CouponMeta? Meta);

                            public static class PromoEvaluator
                            {
                                public static int Evaluate(int amountCents, Coupon? coupon)
                                {
                                    if (coupon is null)
                                    {
                                        return amountCents;
                                    }

                                    // v2.3.8 regression: dereferences coupon.Meta without null guard (throws on LEGACY_NULL_META).
                                    return ApplyDiscount(amountCents, coupon.Meta!.DiscountPct);
                                }

                                private static int ApplyDiscount(int amountCents, int discountPct) =>
                                    amountCents - (amountCents * discountPct / 100);
                            }
                            """
                    }),
                    "open_fix_pr" => JsonSerializer.Serialize(new
                    {
                        pullRequest = new
                        {
                            number = 42,
                            url = "https://github.com/anktsrkr/sentinelops-checkout-demo/pull/42",
                            state = "open"
                        }
                    }),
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
                        ["isError"] = toolName == "read_repo_file" && FailReadRepoFile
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
        var sharedStore = new TestJsonCheckpointStore();
        var jsonOptions = PostgresJsonCheckpointStore.CreateJsonOptions();

        // Instance A runs alert and pauses at the RequestPort Tier2ApprovalGate checkpoint.
        var orchestratorA = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            bus,
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: chat,
            checkpointManager: CheckpointManager.CreateJson(sharedStore, jsonOptions));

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
        var runResult = await orchestratorA.RunAlertAsync(initial);
        Assert.True(runResult.Accepted);
        Assert.Equal(IncidentStatus.AwaitingApproval, runResult.Incident.Status);
        Assert.NotNull(runResult.Incident.Approval);
        Assert.Equal("rollback_release", runResult.Incident.Approval!.Action.ToolName);
        Assert.DoesNotContain("rollback_release", stubMcp.CalledTools);
        Assert.Contains(runResult.AuditEntries, a => a.ToolName == "rollback_release" && a.Verdict == PolicyVerdict.BlockForApproval);
        Assert.True(runResult.Incident.TokensUsed > 0);
        Assert.True(sharedStore.CheckpointCount >= 1);

        // Simulate IIS app pool recycle: brand-new Instance B backed only by sharedStore.
        var orchestratorB = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            bus,
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: chat,
            checkpointManager: CheckpointManager.CreateJson(sharedStore, jsonOptions));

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
        var tamperedResult = await orchestratorB.ResumeAfterApprovalAsync(runResult.Incident, tamperedDecision);
        Assert.False(tamperedResult.Accepted);
        Assert.Contains("mismatch", tamperedResult.Error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("rollback_release", stubMcp.CalledTools);

        // Matching digest MUST resume from checkpoint, execute rollback_release, verify SLO soak, and resolve incident.
        var validDecision = tamperedDecision with { PayloadSha256 = runResult.Incident.Approval.PayloadSha256 };
        var resumeResult = await orchestratorB.ResumeAfterApprovalAsync(runResult.Incident, validDecision);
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

    [Fact]
    public async Task CodeBugOpensFixPrAndPopulatesPrUrl()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("agents-pr-1");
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
        var chat = new FakeChatClient(p => $"Synthesized: {p.Split('\n').FirstOrDefault()}");
        var orchestrator = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            new InProcessIncidentEventBus(),
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: chat,
            checkpointManager: CheckpointManager.CreateJson(new TestJsonCheckpointStore(), PostgresJsonCheckpointStore.CreateJsonOptions()));

        var now = DateTimeOffset.UtcNow;
        var initial = new IncidentRecord(
            Id: "INC-BUG-042",
            Title: "NullReferenceException in PromoEvaluator on LEGACY_NULL_META",
            Status: IncidentStatus.AlertReceived,
            Category: IncidentCategory.Unknown,
            Severity: ContractValues.Severity.Warning,
            ServiceName: "sentinelops-checkout",
            StartedAt: now,
            TokensUsed: 0,
            TokenBudget: 12000,
            Alert: new AlertEnvelope(
                "fp-code-bug-42",
                "sentinelops-checkout",
                ContractValues.Severity.Warning,
                "NullReferenceException in PromoEvaluator.cs:39 for LEGACY_NULL_META coupon",
                now,
                "trace-bug-42",
                new Dictionary<string, string> { ["scenario"] = "code-bug" }),
            DagNodes: [],
            DagEdges: [],
            Timeline: [],
            ScenarioId: "code-bug");

        var result = await orchestrator.RunAlertAsync(initial);
        Assert.True(result.Accepted);
        Assert.Equal(IncidentStatus.Resolved, result.Incident.Status);
        Assert.Contains("read_repo_file", stubMcp.CalledTools);
        Assert.Contains("open_fix_pr", stubMcp.CalledTools);
        Assert.True(stubMcp.CapturedArgs.TryGetValue("open_fix_pr", out var prArgs));
        Assert.StartsWith("fix/", prArgs.GetProperty("headBranch").GetString(), StringComparison.Ordinal);
        Assert.Equal("src/CheckoutDemo/Promo/PromoEvaluator.cs", prArgs.GetProperty("filePath").GetString());
        var updatedContent = prArgs.GetProperty("updatedContent").GetString() ?? "";
        Assert.Contains("if (coupon.Meta is null)", updatedContent, StringComparison.Ordinal);
        Assert.DoesNotContain("coupon.Meta!.DiscountPct", updatedContent, StringComparison.Ordinal);
        Assert.Equal("https://github.com/anktsrkr/sentinelops-checkout-demo/pull/42", result.Incident.PrUrl);
        Assert.Contains(result.Incident.DagNodes, n => n.Id == "mcp" && n.Label == "mcp-github");
    }

    [Fact]
    public void UnwrapToolResultEnvelopeExtractsTextContentAndPropagatesErrorFlag()
    {
        var inner = JsonSerializer.Serialize(new
        {
            pullRequest = new { url = "https://github.com/anktsrkr/sentinelops-checkout-demo/pull/99" }
        });
        var envelope = JsonSerializer.Serialize(new
        {
            content = new[] { new { type = "text", text = inner } },
            isError = false
        });

        var isErr = false;
        var unwrapped = McpToolGateway.UnwrapToolResultEnvelope(envelope, ref isErr);
        Assert.False(isErr);
        Assert.Equal(inner, unwrapped);

        var errEnvelope = JsonSerializer.Serialize(new
        {
            content = new[] { new { type = "text", text = "{\"error\":\"boom\"}" } },
            isError = true
        });
        var errOut = McpToolGateway.UnwrapToolResultEnvelope(errEnvelope, ref isErr);
        Assert.True(isErr);
        Assert.Equal("{\"error\":\"boom\"}", errOut);

        var plainErr = false;
        Assert.Equal(inner, McpToolGateway.UnwrapToolResultEnvelope(inner, ref plainErr));
        Assert.False(plainErr);

        // Polymorphic Microsoft.Extensions.AI TextContent envelope returned by TaskAwareMcpClientAIFunction
        var textContentEnvelope = JsonSerializer.Serialize(new JsonObject
        {
            ["$type"] = "text",
            ["text"] = inner
        });
        var tcErr = false;
        Assert.Equal(inner, McpToolGateway.UnwrapToolResultEnvelope(textContentEnvelope, ref tcErr));
        Assert.False(tcErr);

        // Polymorphic AIContent[] array envelope
        var aiArrayEnvelope = JsonSerializer.Serialize(new JsonArray
        {
            new JsonObject { ["$type"] = "text", ["text"] = inner }
        });
        var arrErr = false;
        Assert.Equal(inner, McpToolGateway.UnwrapToolResultEnvelope(aiArrayEnvelope, ref arrErr));
        Assert.False(arrErr);

        // Nested TextContent wrapping an error CallToolResult
        var nestedErrEnvelope = JsonSerializer.Serialize(new JsonObject
        {
            ["$type"] = "text",
            ["text"] = errEnvelope
        });
        var nestedErr = false;
        Assert.Equal("{\"error\":\"boom\"}", McpToolGateway.UnwrapToolResultEnvelope(nestedErrEnvelope, ref nestedErr));
        Assert.True(nestedErr);

        // Ordinary JSON array stays intact
        var plainArray = "[{\"id\":1}]";
        var plainArrErr = false;
        Assert.Equal(plainArray, McpToolGateway.UnwrapToolResultEnvelope(plainArray, ref plainArrErr));
        Assert.False(plainArrErr);
    }

    [Fact]
    public void ExtractToolResultTextHandlesAgentFrameworkMcpReturnShapes()
    {
        var inner = "{\"source\":\"prometheus\",\"statusCode\":200}";

        var isErr = false;
        Assert.Equal(inner, McpToolGateway.ExtractToolResultText(new TextContent(inner), ref isErr));
        Assert.False(isErr);

        AIContent[] contents = [new TextContent("line1"), new TextContent("line2")];
        Assert.Equal("line1\nline2", McpToolGateway.ExtractToolResultText(contents, ref isErr));
        Assert.False(isErr);

        var ctr = new CallToolResult
        {
            IsError = true,
            Content = [new TextContentBlock { Text = "{\"error\":\"boom\"}" }]
        };
        Assert.Equal("{\"error\":\"boom\"}", McpToolGateway.ExtractToolResultText(ctr, ref isErr));
        Assert.True(isErr);

        var je = JsonSerializer.SerializeToElement(new { ok = true });
        var jeErr = false;
        Assert.Equal(je.GetRawText(), McpToolGateway.ExtractToolResultText(je, ref jeErr));
        Assert.False(jeErr);
    }

    [Fact]
    public async Task CodeBugFlowEscalatesWhenReadRepoFileFailsAndDoesNotClaimResolved()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("agents-test-skip");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SENTINELOPS_JWKS_JSON"] = jwks,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = pem,
                ["SENTINELOPS_JWT_KEY_ID"] = kid,
                ["MCP_BASE_URL"] = "https://mcp.stub.local",
                ["SOAK_WINDOW_SECONDS"] = "0"
            })
            .Build();

        var options = new AgentsHostOptions(config);
        var authState = new AgentsAuthState(options);
        var stubMcp = new StubMcpHttpHandler { FailReadRepoFile = true };
        var gateway = new McpToolGateway(new StubHttpClientFactory(stubMcp), options, authState, NullLogger<McpToolGateway>.Instance);
        var catalog = new AgentCardCatalog(options, authState);
        var orchestrator = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            new InProcessIncidentEventBus(),
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: new FakeChatClient(_ => "RCA summary"),
            checkpointManager: CheckpointManager.CreateJson(new TestJsonCheckpointStore(), PostgresJsonCheckpointStore.CreateJsonOptions()));

        var now = DateTimeOffset.UtcNow;
        var initial = new IncidentRecord(
            Id: "INC-BUG-SKIP",
            Title: "NullReferenceException in PromoEvaluator on LEGACY_NULL_META",
            Status: IncidentStatus.AlertReceived,
            Category: IncidentCategory.Unknown,
            Severity: ContractValues.Severity.Warning,
            ServiceName: "sentinelops-checkout",
            StartedAt: now,
            TokensUsed: 0,
            TokenBudget: 12000,
            Alert: new AlertEnvelope(
                "fp-code-bug-skip",
                "sentinelops-checkout",
                ContractValues.Severity.Warning,
                "NullReferenceException in PromoEvaluator.cs:39",
                now,
                "trace-bug-skip",
                new Dictionary<string, string> { ["scenario"] = "code-bug" }),
            DagNodes: [],
            DagEdges: [],
            Timeline: [],
            ScenarioId: "code-bug");

        var result = await orchestrator.RunAlertAsync(initial);
        Assert.False(result.Accepted);
        Assert.Equal(IncidentStatus.EscalatedHuman, result.Incident.Status);
        Assert.Null(result.Incident.PrUrl);
        Assert.Contains("read_repo_file", stubMcp.CalledTools);
        Assert.DoesNotContain("open_fix_pr", stubMcp.CalledTools);
        Assert.DoesNotContain("get_service_health", stubMcp.CalledTools);
    }

    [Fact]
    public async Task CodeBugFlowEscalatesWhenHealthPayloadMissingMetrics()
    {
        var (kid, pem, jwks) = Es256KeyRing.GenerateKeyPairMaterial("agents-test-health");
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SENTINELOPS_JWKS_JSON"] = jwks,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = pem,
                ["SENTINELOPS_JWT_KEY_ID"] = kid,
                ["MCP_BASE_URL"] = "https://mcp.stub.local",
                ["SOAK_WINDOW_SECONDS"] = "0"
            })
            .Build();

        var options = new AgentsHostOptions(config);
        var authState = new AgentsAuthState(options);
        var stubMcp = new StubMcpHttpHandler { ReturnMalformedHealth = true };
        var gateway = new McpToolGateway(new StubHttpClientFactory(stubMcp), options, authState, NullLogger<McpToolGateway>.Instance);
        var catalog = new AgentCardCatalog(options, authState);
        var orchestrator = new IncidentOrchestrator(
            options,
            gateway,
            catalog,
            new InProcessIncidentEventBus(),
            NullLogger<IncidentOrchestrator>.Instance,
            chatClient: new FakeChatClient(_ => "RCA summary"),
            checkpointManager: CheckpointManager.CreateJson(new TestJsonCheckpointStore(), PostgresJsonCheckpointStore.CreateJsonOptions()));

        var now = DateTimeOffset.UtcNow;
        var initial = new IncidentRecord(
            Id: "INC-BUG-HEALTH",
            Title: "NullReferenceException in PromoEvaluator on LEGACY_NULL_META",
            Status: IncidentStatus.AlertReceived,
            Category: IncidentCategory.Unknown,
            Severity: ContractValues.Severity.Warning,
            ServiceName: "sentinelops-checkout",
            StartedAt: now,
            TokensUsed: 0,
            TokenBudget: 12000,
            Alert: new AlertEnvelope(
                "fp-code-bug-health",
                "sentinelops-checkout",
                ContractValues.Severity.Warning,
                "NullReferenceException in PromoEvaluator.cs:39",
                now,
                "trace-bug-health",
                new Dictionary<string, string> { ["scenario"] = "code-bug" }),
            DagNodes: [],
            DagEdges: [],
            Timeline: [],
            ScenarioId: "code-bug");

        var result = await orchestrator.RunAlertAsync(initial);
        Assert.Equal(IncidentStatus.EscalatedHuman, result.Incident.Status);
        Assert.NotNull(result.Incident.Verification);
        Assert.False(result.Incident.Verification!.SloRecovered);
    }

    private sealed class CallbackHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            fn(request, cancellationToken);
    }
}
