using System.Text.Json;
using System.Text.Json.Nodes;
using AgentHooks;
using SentinelOps.Contracts;
using SentinelOps.Policy;
using Xunit;

namespace SentinelOps.Policy.Tests;

public sealed class PolicyAndContractsTests
{
    [Fact]
    public void PayloadDigestIsCanonicalAcrossKeyOrderAndRejectsTampering()
    {
        var digestA = PayloadDigest.Compute(
            "rollback_release",
            """{"targetVersion":"v2.3.7","service":"sentinelops-checkout"}""",
            "sentinelops-checkout",
            "prod");

        var digestB = PayloadDigest.Compute(
            "rollback_release",
            """{"service": "sentinelops-checkout", "targetVersion": "v2.3.7"}""",
            "sentinelops-checkout",
            "prod");

        var tampered = PayloadDigest.Compute(
            "rollback_release",
            """{"service":"sentinelops-checkout","targetVersion":"v2.3.6"}""",
            "sentinelops-checkout",
            "prod");

        Assert.Equal(digestA, digestB);
        Assert.True(PayloadDigest.VerifyConstantTime(digestA, digestB));
        Assert.False(PayloadDigest.VerifyConstantTime(digestA, tampered));
        Assert.False(PayloadDigest.VerifyConstantTime(digestA, null));
    }

    [Theory]
    [InlineData("xoxb-1234567890-abcdef")]
    [InlineData("xapp-1-A123456789-abcdef")]
    [InlineData("glsa_abcdef1234567890")]
    [InlineData("glc_abcdef1234567890")]
    [InlineData("ghp_1234567890abcdefghij")]
    [InlineData("github_pat_11ABCDEF1234567890")]
    [InlineData("sk-proj-1234567890abcdef")]
    [InlineData("Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.abc.def")]
    [InlineData("postgresql://admin:supersecret@ep-demo.neon.tech/neondb?sslmode=require")]
    public void SecretScrubberRedactsKnownCredentialPatterns(string raw)
    {
        var scrubbed = SecretScrubber.Scrub(raw);
        Assert.NotEqual(raw, scrubbed);
        Assert.False(SecretScrubber.ContainsSecret(scrubbed));
        Assert.DoesNotContain("supersecret", scrubbed, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJhbGciOiJFUzI1NiJ9", scrubbed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InterceptorDeniesUnknownToolFailClosed()
    {
        var audits = new List<PolicyAuditEntry>();
        var interceptor = new SentinelOpsPolicyInterceptor(new PolicyInterceptorOptions(
            IncidentId: "INC-1",
            AgentId: "a2a-remediation",
            AuditSink: entry =>
            {
                audits.Add(entry);
                return ValueTask.CompletedTask;
            }));

        var builder = new AgentContextBuilder("a2a-remediation", "maf", "sess-1");
        var ctx = builder.PreToolCall("call-1", "drop_database_schema", new JsonObject { ["target"] = "prod" });

        var verdict = await interceptor.InterceptAsync(ctx, CancellationToken.None);
        verdict.Validate();

        Assert.Equal(Decision.Deny, verdict.Decision);
        Assert.Equal("unknown_tool_denied", verdict.Reason);
        Assert.Single(audits);
        Assert.Equal(PolicyVerdict.DenyUnknownTool, audits[0].Verdict);
    }

    [Fact]
    public async Task InterceptorBlocksDirectTier2ExecutionAndEmitsDigestProposal()
    {
        var audits = new List<PolicyAuditEntry>();
        var interceptor = new SentinelOpsPolicyInterceptor(new PolicyInterceptorOptions(
            IncidentId: "INC-2041",
            AgentId: "a2a-remediation",
            Target: "sentinelops-checkout",
            Environment: "prod",
            AuditSink: entry =>
            {
                audits.Add(entry);
                return ValueTask.CompletedTask;
            }));

        var args = new JsonObject { ["service"] = "sentinelops-checkout", ["targetVersion"] = "v2.3.7" };
        var builder = new AgentContextBuilder("a2a-remediation", "maf", "sess-2");
        var ctx = builder.PreToolCall("call-2", "rollback_release", args);

        var verdict = await interceptor.InterceptAsync(ctx, CancellationToken.None);
        verdict.Validate();

        Assert.Equal(Decision.Deny, verdict.Decision);
        Assert.Equal("tier2_approval_required", verdict.Reason);
        Assert.NotNull(verdict.Approval);

        var expectedDigest = PayloadDigest.Compute("rollback_release", args.ToJsonString(), "sentinelops-checkout", "prod");
        Assert.Equal(expectedDigest, verdict.Approval!["payloadSha256"]!.GetValue<string>());
        Assert.Single(audits);
        Assert.Equal(PolicyVerdict.BlockForApproval, audits[0].Verdict);
    }

    [Fact]
    public async Task InterceptorAllowsTier0AndScrubsPostToolSecretsWithAudit()
    {
        var audits = new List<PolicyAuditEntry>();
        var interceptor = new SentinelOpsPolicyInterceptor(new PolicyInterceptorOptions(
            IncidentId: "INC-99",
            AgentId: "a2a-diagnostics",
            AuditSink: entry =>
            {
                audits.Add(entry);
                return ValueTask.CompletedTask;
            }));

        var builder = new AgentContextBuilder("a2a-diagnostics", "maf", "sess-3");
        var pre = builder.PreToolCall("c-1", "query_loki", new JsonObject { ["selector"] = "{service=\"checkout\"}" });
        var preResp = await interceptor.InterceptAsync(pre, CancellationToken.None);
        Assert.Equal(Decision.Allow, preResp.Decision);

        var post = builder.PostToolCall(
            "c-1",
            "query_loki",
            new JsonObject { ["selector"] = "{service=\"checkout\"}" },
            JsonValue.Create("error connecting to postgresql://user:secretpw@db.neon.tech/app token=xoxb-1234567890-abcdef"),
            isError: false,
            durationMs: 42.3);

        var postResp = await interceptor.InterceptAsync(post, CancellationToken.None);
        postResp.Validate();

        Assert.Equal(Decision.Transform, postResp.Decision);
        Assert.NotNull(postResp.Transform);
        var transformed = postResp.Transform!.Value!.ToJsonString();
        Assert.DoesNotContain("secretpw", transformed, StringComparison.Ordinal);
        Assert.DoesNotContain("xoxb-1234567890", transformed, StringComparison.Ordinal);
        Assert.Single(audits);
        Assert.Equal(PolicyVerdict.Allow, audits[0].Verdict);
        Assert.Equal(42, audits[0].LatencyMs);
    }

    [Fact]
    public async Task InterceptorValidatesStructuredOutputDtoAndBlocksSecrets()
    {
        var interceptor = new SentinelOpsPolicyInterceptor(new PolicyInterceptorOptions(
            IncidentId: "INC-55",
            AgentId: "a2a-verification",
            OutputValidator: SentinelOpsPolicyInterceptor.ValidateDtoJson<VerificationResult>));

        var builder = new AgentContextBuilder("a2a-verification", "maf", "sess-4");

        var badJsonCtx = builder.Output(JsonValue.Create("not valid dto json"));
        var badResp = await interceptor.InterceptAsync(badJsonCtx, CancellationToken.None);
        Assert.Equal(Decision.Deny, badResp.Decision);
        Assert.Equal("invalid_output_dto", badResp.Reason);

        var validDto = new VerificationResult(
            IncidentId: "INC-55",
            SloRecovered: true,
            ErrorRatePct: 0.12,
            P95LatencyMs: 135,
            Summary: "All green");
        var goodJson = JsonSerializer.Serialize(validDto, SentinelOpsJson.DefaultOptions);
        var goodResp = await interceptor.InterceptAsync(builder.Output(JsonValue.Create(goodJson)), CancellationToken.None);
        Assert.Equal(Decision.Allow, goodResp.Decision);
    }

    [Fact]
    public void ContractsSerializeCamelCaseMatchingWebContractsTs()
    {
        var action = new RemediationAction(
            ActionId: "act-1",
            McpServer: "mcp-runtime-ops",
            ToolName: "rollback_release",
            ArgumentsJson: """{"service":"sentinelops-checkout","targetVersion":"v2.3.7"}""",
            Tier: RiskTier.Tier2ProdMutation,
            RollbackToolName: "deploy_release",
            RollbackArgumentsJson: """{"service":"sentinelops-checkout","targetVersion":"v2.3.8"}""",
            BlastRadiusSummary: "Single worker recycle",
            IdempotencyKey: "idem-1",
            PayloadSha256: "abc123");

        var json = JsonSerializer.Serialize(action, SentinelOpsJson.DefaultOptions);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal("act-1", root.GetProperty("actionId").GetString());
        Assert.Equal("mcp-runtime-ops", root.GetProperty("mcpServer").GetString());
        Assert.Equal(2, root.GetProperty("tier").GetInt32());
        Assert.Equal("abc123", root.GetProperty("payloadSha256").GetString());

        var entry = new PolicyAuditEntry(
            Id: "aud-1",
            IncidentId: "INC-1",
            AgentId: "a2a-remediation",
            McpServer: "mcp-runtime-ops",
            ToolName: "rollback_release",
            Tier: RiskTier.Tier2ProdMutation,
            Verdict: PolicyVerdict.BlockForApproval,
            ArgsRedactedJson: "{}",
            IdempotencyKey: "idem-1",
            LatencyMs: 15,
            TokensUsed: 1200,
            Timestamp: DateTimeOffset.UtcNow);

        using var auditDoc = JsonDocument.Parse(JsonSerializer.Serialize(entry, SentinelOpsJson.DefaultOptions));
        Assert.Equal("BlockForApproval", auditDoc.RootElement.GetProperty("verdict").GetString());
        Assert.Equal(2, auditDoc.RootElement.GetProperty("tier").GetInt32());
    }
}
