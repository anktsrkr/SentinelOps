using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using SentinelOps.A2A.Hosting;
using SentinelOps.Host.Mcp;
using SentinelOps.Policy;
using Xunit;

namespace SentinelOps.Mcp.Tests;

public sealed class McpHostTests
{
    private const string DemoRepo = "anktsrkr/sentinelops-checkout-demo";

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }

    private sealed record TestHarness(
        WebApplication App,
        string BaseUrl,
        HttpClient RawClient,
        Es256KeyRing AgentSigner,
        Es256KeyRing McpVerifier,
        List<(HttpMethod Method, string Uri, string? AuthHeader, string? IdempotencyKey, string? Body)> CapturedRequests)
        : IAsyncDisposable
    {
        public string IssueInboundToken(
            string issuer = "sentinelops-agents",
            string audience = "sentinelops-mcp",
            string subject = "a2a-diagnostics",
            TimeSpan? lifetime = null,
            Es256KeyRing? signerOverride = null) =>
            Es256ServiceJwt.IssueToken(
                signerOverride ?? AgentSigner,
                issuer,
                audience,
                subject,
                lifetime ?? TimeSpan.FromMinutes(5));

        public async Task<McpClient> CreateMcpClientAsync(string routeSegment, string? bearerToken = null)
        {
            var token = bearerToken ?? IssueInboundToken();
            var transport = new HttpClientTransport(new HttpClientTransportOptions
            {
                Endpoint = new Uri($"{BaseUrl}/mcp/{routeSegment}"),
                TransportMode = HttpTransportMode.StreamableHttp,
                AdditionalHeaders = new Dictionary<string, string>
                {
                    ["Authorization"] = $"Bearer {token}"
                }
            });

            return await McpClient.CreateAsync(transport);
        }

        public async ValueTask DisposeAsync()
        {
            RawClient.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();
            AgentSigner.Dispose();
            McpVerifier.Dispose();
        }
    }

    private static string ResolveSkillsDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "skills");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "deploy-regression-rollback", "SKILL.md")))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo skills/ directory.");
    }

    private static async Task<TestHarness> StartHostAsync(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>? downstream = null,
        bool configureInboundAuth = true,
        bool configureOutboundSigning = true,
        Dictionary<string, string?>? extraConfig = null)
    {
        var (agentKid, agentPem, agentJwks) = Es256KeyRing.GenerateKeyPairMaterial("agent-test-kid");
        var (mcpKid, mcpPem, mcpJwks) = Es256KeyRing.GenerateKeyPairMaterial("mcp-test-kid");
        var agentSigner = Es256KeyRing.FromPemAndJwks(agentKid, agentPem, agentJwks);
        var mcpVerifier = Es256KeyRing.FromPinnedJwks(mcpJwks);

        var config = new Dictionary<string, string?>
        {
            ["GRAFANA_URL"] = "https://grafana.stub",
            ["GRAFANA_API_TOKEN"] = "glsa_stub_token_value",
            ["CHECKOUT_BASE_URL"] = "https://checkout.stub",
            ["DEMO_GITHUB_REPO"] = DemoRepo,
            ["DEMO_GITHUB_TOKEN"] = "github_pat_stub_token_value",
            ["GITHUB_API_BASE_URL"] = "https://github-api.stub",
            ["SLACK_BOT_TOKEN"] = "xoxb-stub-token-123456789",
            ["SLACK_CHANNEL_ID"] = "C0TEST123",
            ["SLACK_API_BASE_URL"] = "https://slack-api.stub/api",
            ["SKILLS_DIRECTORY"] = ResolveSkillsDirectory(),
            ["MCP_MAX_RESPONSE_BYTES"] = "8192"
        };

        if (configureInboundAuth)
        {
            config["SENTINELOPS_JWKS_JSON"] = agentJwks;
        }
        if (configureOutboundSigning)
        {
            config["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = mcpPem;
            config["SENTINELOPS_JWT_KEY_ID"] = mcpKid;
        }

        if (extraConfig is not null)
        {
            foreach (var (k, v) in extraConfig)
            {
                config[k] = v;
            }
        }

        var captured = new List<(HttpMethod, string, string?, string?, string?)>();
        var handlerFunc = downstream ?? ((_, _) => Task.FromResult(JsonResponse("{}")));

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(config);

        builder.AddMcpHostServices(() => new StubHttpMessageHandler(async (req, ct) =>
        {
            string? body = null;
            if (req.Content is not null)
            {
                body = await req.Content.ReadAsStringAsync(ct);
            }
            captured.Add((
                req.Method,
                req.RequestUri!.ToString(),
                req.Headers.Authorization?.ToString(),
                req.Headers.TryGetValues("X-Idempotency-Key", out var vals) ? vals.FirstOrDefault() : null,
                body));
            return await handlerFunc(req, ct);
        }));

        var app = builder.Build();
        app.MapMcpHostEndpoints();
        await app.StartAsync();

        var address = app.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses.Single();

        var rawClient = new HttpClient { BaseAddress = new Uri(address) };
        return new TestHarness(app, address.TrimEnd('/'), rawClient, agentSigner, mcpVerifier, captured);
    }

    private static HttpResponseMessage JsonResponse(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };

    private static string GetText(CallToolResult result) =>
        Assert.IsType<TextContentBlock>(Assert.Single(result.Content)).Text;

    [Fact]
    public async Task All_Five_Mcp_Servers_Match_ToolRiskCatalog_Default_Verbatim()
    {
        await using var harness = await StartHostAsync();
        var serverRoutes = new (string Route, string ServerName)[]
        {
            ("observability", "mcp-observability"),
            ("github", "mcp-github"),
            ("runtime-ops", "mcp-runtime-ops"),
            ("skills", "mcp-skills-registry"),
            ("comms", "mcp-comms")
        };

        var discoveredQualified = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (route, serverName) in serverRoutes)
        {
            await using var client = await harness.CreateMcpClientAsync(route);
            var tools = await client.ListToolsAsync();

            var expected = ToolRiskCatalog.Default.Entries
                .Where(e => string.Equals(e.McpServer, serverName, StringComparison.OrdinalIgnoreCase))
                .Select(e => e.ToolName)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            var actual = tools
                .Select(t => t.Name)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            Assert.Equal(expected, actual);

            foreach (var tool in tools)
            {
                Assert.True(ToolRiskCatalog.Default.TryResolve(serverName, tool.Name, out _));
                discoveredQualified.Add($"{serverName}:{tool.Name}");
                // Ensure DI-injected client parameter is never leaked into the JSON schema.
                Assert.False(tool.JsonSchema.TryGetProperty("properties", out var props) && props.TryGetProperty("client", out _),
                    $"Tool {tool.Name} leaked DI parameter 'client' into schema.");
            }
        }

        Assert.Equal(ToolRiskCatalog.Default.Entries.Count, discoveredQualified.Count);
    }

    [Fact]
    public async Task Mcp_Endpoints_Fail_Closed_503_Unconfigured_401_Invalid_And_200_Valid_Es256()
    {
        await using (var unconfigured = await StartHostAsync(configureInboundAuth: false))
        {
            var health = await unconfigured.RawClient.GetAsync("/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);

            var resp = await unconfigured.RawClient.PostAsync(
                "/mcp/observability",
                new StringContent("{}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        }

        await using var harness = await StartHostAsync();
        var (otherKid, otherPem, otherJwks) = Es256KeyRing.GenerateKeyPairMaterial("rogue-kid");
        using var rogueSigner = Es256KeyRing.FromPemAndJwks(otherKid, otherPem, otherJwks);

        // Missing Authorization header -> 401
        var noAuth = await harness.RawClient.PostAsync("/mcp/observability", new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, noAuth.StatusCode);

        // Untrusted kid -> 401
        using var untrustedReq = new HttpRequestMessage(HttpMethod.Post, "/mcp/observability")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };
        untrustedReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", harness.IssueInboundToken(signerOverride: rogueSigner));
        Assert.Equal(HttpStatusCode.Unauthorized, (await harness.RawClient.SendAsync(untrustedReq)).StatusCode);

        // Wrong audience -> 401
        using var wrongAudReq = new HttpRequestMessage(HttpMethod.Post, "/mcp/observability")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };
        wrongAudReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", harness.IssueInboundToken(audience: "wrong-aud"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await harness.RawClient.SendAsync(wrongAudReq)).StatusCode);

        // Unknown route with valid JWT -> 404
        using var unknownRoute = new HttpRequestMessage(HttpMethod.Post, "/mcp/does-not-exist")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };
        unknownRoute.Headers.Authorization = new AuthenticationHeaderValue("Bearer", harness.IssueInboundToken());
        Assert.Equal(HttpStatusCode.NotFound, (await harness.RawClient.SendAsync(unknownRoute)).StatusCode);

        // Valid JWT succeeds over full MCP client handshake
        await using var mcpClient = await harness.CreateMcpClientAsync("observability");
        var tools = await mcpClient.ListToolsAsync();
        Assert.Equal(4, tools.Count);
    }

    [Fact]
    public async Task Observability_Tools_Format_Queries_Truncate_And_Scrub_Secrets()
    {
        var oversizedLogLine = new string('A', 12_000);
        await using var harness = await StartHostAsync((req, _) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            return Task.FromResult(path switch
            {
                "/api/datasources" => JsonResponse("""
                    [
                      {"type":"prometheus","uid":"prom-uid","name":"grafanacloud-prom"},
                      {"type":"loki","uid":"loki-uid","name":"grafanacloud-logs"},
                      {"type":"tempo","uid":"tempo-uid","name":"grafanacloud-traces"}
                    ]
                    """),
                "/api/datasources/proxy/uid/prom-uid/api/v1/query" =>
                    JsonResponse("""{"status":"success","data":{"resultType":"vector","result":[]}}"""),
                "/api/datasources/proxy/uid/loki-uid/loki/api/v1/query_range" =>
                    JsonResponse(JsonSerializer.Serialize(new
                    {
                        status = "success",
                        msg = "leaked postgresql://admin:topsecret@ep.neon.tech/db token=glsa_supersecret123456",
                        padding = oversizedLogLine
                    })),
                "/api/datasources/proxy/uid/tempo-uid/api/traces/81662028c13c34b93ff45c67bfb7785b" =>
                    JsonResponse("""{"batches":[{"resource":{}}]}"""),
                "/api/deployments" =>
                    JsonResponse("""[{"releaseVersion":"v2.3.7","status":"Active"}]"""),
                _ => JsonResponse("{}", HttpStatusCode.NotFound)
            });
        });

        await using var client = await harness.CreateMcpClientAsync("observability");

        var prom = await client.CallToolAsync("query_prometheus", new Dictionary<string, object?>
        {
            ["query"] = "up{service_name=\"sentinelops-checkout\"}"
        });
        Assert.NotEqual(true, prom.IsError);
        Assert.Contains("prom-uid", harness.CapturedRequests.Select(r => r.Uri).First(u => u.Contains("/api/v1/query")));

        var loki = await client.CallToolAsync("query_loki", new Dictionary<string, object?>
        {
            ["selectorOrQuery"] = "{service_name=\"sentinelops-checkout\"}",
            ["limit"] = 10
        });
        Assert.NotEqual(true, loki.IsError);
        var lokiText = GetText(loki);
        Assert.DoesNotContain("topsecret", lokiText, StringComparison.Ordinal);
        Assert.DoesNotContain("glsa_supersecret123456", lokiText, StringComparison.Ordinal);
        Assert.Contains("TRUNCATED", lokiText, StringComparison.OrdinalIgnoreCase);

        var tempo = await client.CallToolAsync("query_tempo", new Dictionary<string, object?>
        {
            ["traceId"] = "81662028c13c34b93ff45c67bfb7785b"
        });
        Assert.NotEqual(true, tempo.IsError);
        Assert.Contains("81662028c13c34b93ff45c67bfb7785b", harness.CapturedRequests.Last().Uri);

        var deploys = await client.CallToolAsync("list_recent_deploys", new Dictionary<string, object?> { ["limit"] = 5 });
        Assert.NotEqual(true, deploys.IsError);
        Assert.Contains("v2.3.7", GetText(deploys));
    }

    [Fact]
    public async Task GitHub_Tools_Enforce_Repo_Scope_Block_Main_And_Open_Fix_Pr()
    {
        await using var harness = await StartHostAsync((req, _) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Get && path == $"/repos/{DemoRepo}/git/ref/heads/main")
            {
                return Task.FromResult(JsonResponse("""{"object":{"sha":"deadbeef1234"}}"""));
            }
            if (req.Method == HttpMethod.Post && path == $"/repos/{DemoRepo}/git/refs")
            {
                return Task.FromResult(JsonResponse("""{"ref":"refs/heads/fix/tax-zero"}""", HttpStatusCode.Created));
            }
            if (req.Method == HttpMethod.Get && path == $"/repos/{DemoRepo}/contents/src/CheckoutDemo/Tax/TaxCalculator.cs")
            {
                return Task.FromResult(JsonResponse("""{"sha":"file-sha-1"}"""));
            }
            if (req.Method == HttpMethod.Put && path == $"/repos/{DemoRepo}/contents/src/CheckoutDemo/Tax/TaxCalculator.cs")
            {
                return Task.FromResult(JsonResponse("""{"commit":{"sha":"commit-sha-2"}}"""));
            }
            if (req.Method == HttpMethod.Post && path == $"/repos/{DemoRepo}/pulls")
            {
                return Task.FromResult(JsonResponse("""{"number":42,"html_url":"https://github.com/anktsrkr/sentinelops-checkout-demo/pull/42","state":"open","title":"Fix tax divide by zero"}""", HttpStatusCode.Created));
            }
            return Task.FromResult(JsonResponse("{}", HttpStatusCode.NotFound));
        });

        await using var client = await harness.CreateMcpClientAsync("github");

        // Block foreign repository.
        var badRepo = await client.CallToolAsync("get_commit_diff", new Dictionary<string, object?>
        {
            ["baseRef"] = "v2.3.7",
            ["headRef"] = "v2.3.8",
            ["repo"] = "evil-org/other-repo"
        });
        Assert.True(badRepo.IsError);
        Assert.Contains("repo_forbidden", GetText(badRepo));

        // Block direct push / PR from main.
        var badBranch = await client.CallToolAsync("open_fix_pr", new Dictionary<string, object?>
        {
            ["headBranch"] = "main",
            ["title"] = "Direct main",
            ["body"] = "Should fail",
            ["filePath"] = "src/CheckoutDemo/Tax/TaxCalculator.cs",
            ["updatedContent"] = "// nope"
        });
        Assert.True(badBranch.IsError);
        Assert.Contains("protected_branch", GetText(badBranch));

        // Block path traversal.
        var badPath = await client.CallToolAsync("read_repo_file", new Dictionary<string, object?>
        {
            ["filePath"] = "../../etc/passwd"
        });
        Assert.True(badPath.IsError);
        Assert.Contains("invalid_path", GetText(badPath));

        // Valid fix/* draft PR workflow.
        var pr = await client.CallToolAsync("open_fix_pr", new Dictionary<string, object?>
        {
            ["headBranch"] = "fix/tax-zero",
            ["title"] = "Fix tax divide by zero",
            ["body"] = "Guard divisor when taxExempt is true",
            ["filePath"] = "src/CheckoutDemo/Tax/TaxCalculator.cs",
            ["updatedContent"] = "public static class TaxCalculator {}",
            ["draft"] = true
        });
        Assert.NotEqual(true, pr.IsError);
        var prText = GetText(pr);
        Assert.Contains("42", prText);
        Assert.Contains("fix/tax-zero", prText);
        Assert.DoesNotContain(harness.CapturedRequests, r => r.Method == HttpMethod.Put && (r.Body?.Contains("\"branch\":\"main\"") ?? false));
    }

    [Fact]
    public async Task RuntimeOps_Tools_Attach_Es256_Jwt_IdempotencyKey_And_Surface_Errors()
    {
        var returnServerError = false;
        await using var harness = await StartHostAsync((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath == "/ops/deployments/rollback")
            {
                return Task.FromResult(returnServerError
                    ? JsonResponse("""{"error":"downstream failure"}""", HttpStatusCode.InternalServerError)
                    : JsonResponse("""{"status":"rolled_back","releaseVersion":"v2.3.7"}"""));
            }
            if (req.RequestUri.AbsolutePath == "/api/annotations")
            {
                return Task.FromResult(JsonResponse("""{"id":7,"message":"Annotation added"}"""));
            }
            return Task.FromResult(JsonResponse("""{"status":"ok"}"""));
        });

        await using var client = await harness.CreateMcpClientAsync("runtime-ops");

        var rollback = await client.CallToolAsync("rollback_release", new Dictionary<string, object?>
        {
            ["targetVersion"] = "v2.3.7",
            ["reason"] = "INC-2041",
            ["idempotencyKey"] = "idem-rollback-2041"
        });
        Assert.NotEqual(true, rollback.IsError);
        Assert.Contains("rolled_back", GetText(rollback));

        var call = harness.CapturedRequests.Single(r => r.Uri.EndsWith("/ops/deployments/rollback", StringComparison.Ordinal));
        Assert.Equal("idem-rollback-2041", call.IdempotencyKey);
        Assert.NotNull(call.AuthHeader);
        Assert.StartsWith("Bearer ", call.AuthHeader!, StringComparison.Ordinal);

        var token = call.AuthHeader!["Bearer ".Length..];
        var validation = Es256ServiceJwt.ValidateToken(
            token,
            harness.McpVerifier,
            new ServiceJwtValidationOptions("sentinelops-mcp", "sentinelops-checkout"));
        Assert.True(validation.Succeeded, validation.FailureReason);

        // Surface downstream 5xx cleanly.
        returnServerError = true;
        var failed = await client.CallToolAsync("rollback_release", new Dictionary<string, object?>
        {
            ["targetVersion"] = "v2.3.7",
            ["idempotencyKey"] = "idem-rollback-fail"
        });
        Assert.True(failed.IsError);
        Assert.Contains("500", GetText(failed));

        // Tier 1 tools work cleanly.
        var retry = await client.CallToolAsync("update_retry_budget", new Dictionary<string, object?>
        {
            ["service"] = "sentinelops-checkout",
            ["maxRetries"] = 2,
            ["backoffMs"] = 500,
            ["idempotencyKey"] = "idem-retry-1"
        });
        Assert.NotEqual(true, retry.IsError);
        Assert.Contains("idem-retry-1", GetText(retry));

        var ann = await client.CallToolAsync("create_grafana_annotation", new Dictionary<string, object?>
        {
            ["text"] = "Rollback triggered for INC-2041",
            ["tags"] = new[] { "sentinelops", "rollback" }
        });
        Assert.NotEqual(true, ann.IsError);
    }

    [Fact]
    public async Task Skills_Tools_Return_Local_Playbooks_With_Isolation_Key()
    {
        await using var harness = await StartHostAsync();
        await using var client = await harness.CreateMcpClientAsync("skills");

        var list = await client.CallToolAsync("list_skills", new Dictionary<string, object?>
        {
            ["tenantId"] = "acme",
            ["role"] = "sre",
            ["agentId"] = "triage-1"
        });
        Assert.NotEqual(true, list.IsError);
        var listText = GetText(list);
        Assert.Contains("tenant:acme|role:sre|agent:triage-1", listText);
        Assert.Contains("deploy-regression-rollback", listText);

        var playbook = await client.CallToolAsync("get_skill_playbook", new Dictionary<string, object?>
        {
            ["skillName"] = "deploy-regression-rollback"
        });
        Assert.NotEqual(true, playbook.IsError);
        Assert.Contains("Deploy Regression Rollback Playbook", GetText(playbook));

        var traversal = await client.CallToolAsync("get_skill_playbook", new Dictionary<string, object?>
        {
            ["skillName"] = "../README"
        });
        Assert.True(traversal.IsError);
    }

    [Fact]
    public async Task Comms_Tools_Format_Approval_Card_With_Digest_Prefix_And_Scrub_Secrets()
    {
        await using var harness = await StartHostAsync((req, _) =>
            Task.FromResult(JsonResponse("""{"ok":true,"channel":"C0TEST123","ts":"1700000000.000100"}""")));

        await using var client = await harness.CreateMcpClientAsync("comms");

        var digest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        var card = await client.CallToolAsync("post_approval_card", new Dictionary<string, object?>
        {
            ["incidentId"] = "INC-2041",
            ["actionId"] = "act-1",
            ["toolName"] = "rollback_release",
            ["target"] = "sentinelops-checkout",
            ["blastRadiusSummary"] = "Single worker recycle; leaked ghp_1234567890abcdefghij",
            ["payloadSha256"] = digest
        });
        Assert.NotEqual(true, card.IsError);

        var slackCall = harness.CapturedRequests.Single(r => r.Uri.EndsWith("/chat.postMessage", StringComparison.Ordinal));
        Assert.NotNull(slackCall.Body);
        Assert.Contains("abcdef012345", slackCall.Body!, StringComparison.Ordinal);
        Assert.Contains("approve_remediation", slackCall.Body!, StringComparison.Ordinal);
        Assert.Contains("reject_remediation", slackCall.Body!, StringComparison.Ordinal);
        Assert.DoesNotContain("ghp_1234567890abcdefghij", slackCall.Body!, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", slackCall.Body!, StringComparison.Ordinal);

        // Parse Block Kit structure cleanly.
        var payload = JsonNode.Parse(slackCall.Body!)!;
        Assert.Equal("C0TEST123", payload["channel"]?.GetValue<string>());
        Assert.True(payload["blocks"]!.AsArray().Count >= 4);
    }
}
