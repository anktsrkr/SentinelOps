using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelOps.Contracts;
using SentinelOps.Host.Web;
using SentinelOps.Policy;
using SentinelOps.Storage;
using Xunit;

namespace SentinelOps.Web.Tests;

public sealed class WebHostIntegrationTests
{
    private sealed class EmptyHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    [Fact]
    public void TryExtractClerkIssuerDecodesPublishableKeyCleanly()
    {
        var pk = "pk_test_" + Convert.ToBase64String(Encoding.UTF8.GetBytes("heroic-glider-7883.clerk.accounts.dev$")).TrimEnd('=');
        var issuer = WebHostOptions.TryExtractClerkIssuer(pk);
        Assert.Equal("https://heroic-glider-7883.clerk.accounts.dev", issuer);
    }

    [Fact]
    public async Task ClerkAuthVerifierEnforcesSignatureExpiryAndOperatorAllowList()
    {
        using var rsa = RSA.Create(2048);
        var pub = rsa.ExportParameters(includePrivateParameters: false);
        var jwks = new JsonObject
        {
            ["keys"] = new JsonArray
            {
                new JsonObject
                {
                    ["kty"] = "RSA",
                    ["kid"] = "clerk-kid-1",
                    ["n"] = Base64Url(pub.Modulus!),
                    ["e"] = Base64Url(pub.Exponent!)
                }
            }
        }.ToJsonString();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CLERK_SECRET_KEY"] = "sk_test_dummy",
                ["CLERK_ISSUER"] = "https://heroic-glider-7883.clerk.accounts.dev",
                ["CLERK_JWKS_JSON"] = jwks,
                ["CLERK_OPERATOR_USER_IDS"] = "user_operator_1"
            })
            .Build();

        var verifier = new ClerkAuthVerifier(new WebHostOptions(config), new EmptyHttpClientFactory());

        // Missing header -> 401
        var missingCtx = new DefaultHttpContext();
        var missingRes = await verifier.AuthorizeOperatorAsync(missingCtx.Request);
        Assert.False(missingRes.Succeeded);
        Assert.Equal(401, missingRes.StatusCode);

        // Valid authorized operator -> 200
        var validToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_operator_1", DateTimeOffset.UtcNow.AddMinutes(5));
        var okCtx = new DefaultHttpContext();
        okCtx.Request.Headers.Authorization = $"Bearer {validToken}";
        var okRes = await verifier.AuthorizeOperatorAsync(okCtx.Request);
        Assert.True(okRes.Succeeded);
        Assert.Equal("user_operator_1", okRes.UserId);

        // Valid signature but not in operator allow-list -> 403
        var strangerToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_stranger", DateTimeOffset.UtcNow.AddMinutes(5));
        var denyCtx = new DefaultHttpContext();
        denyCtx.Request.Headers.Authorization = $"Bearer {strangerToken}";
        var denyRes = await verifier.AuthorizeOperatorAsync(denyCtx.Request);
        Assert.False(denyRes.Succeeded);
        Assert.Equal(403, denyRes.StatusCode);

        // Expired token -> 401
        var expiredToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_operator_1", DateTimeOffset.UtcNow.AddMinutes(-10));
        var expCtx = new DefaultHttpContext();
        expCtx.Request.Headers.Authorization = $"Bearer {expiredToken}";
        var expRes = await verifier.AuthorizeOperatorAsync(expCtx.Request);
        Assert.False(expRes.Succeeded);
        Assert.Equal(401, expRes.StatusCode);
    }

    [Fact]
    public void WebhookHmacVerifierValidatesSlackAndGitHubAndRejectsForgedOrStale()
    {
        const string slackSecret = "test-slack-signing-secret";
        var now = new DateTimeOffset(2026, 12, 25, 3, 0, 0, TimeSpan.Zero);
        var ts = now.ToUnixTimeSeconds().ToString();
        const string body = "payload=%7B%22type%22%3A%22block_actions%22%7D";
        var validSig = WebhookHmacVerifier.ComputeSlackSignature(slackSecret, ts, body);

        Assert.True(WebhookHmacVerifier.VerifySlackSignature(slackSecret, ts, validSig, body, now));
        Assert.False(WebhookHmacVerifier.VerifySlackSignature(slackSecret, ts, "v0=deadbeef", body, now));
        Assert.False(WebhookHmacVerifier.VerifySlackSignature(slackSecret, ts, validSig, body, now.AddMinutes(10)));

        const string ghSecret = "test-gh-webhook-secret";
        var ghBody = Encoding.UTF8.GetBytes("{\"action\":\"opened\"}");
        var validGhSig = WebhookHmacVerifier.ComputeGitHubSignature(ghSecret, ghBody);
        Assert.True(WebhookHmacVerifier.VerifyGitHubSignature(ghSecret, validGhSig, ghBody));
        Assert.False(WebhookHmacVerifier.VerifyGitHubSignature(ghSecret, "sha256=badbad", ghBody));
    }

    [Fact]
    public async Task WebStateServiceRejectsTamperedDigestAndDoubleDecisions()
    {
        var state = new WebStateService(new InProcessIncidentEventBus(), NullLogger<WebStateService>.Instance);
        var argsJson = "{\"targetVersion\":\"v2.3.7\"}";
        var digest = PayloadDigest.Compute("rollback_release", argsJson, "sentinelops-checkout", "prod");
        var now = DateTimeOffset.UtcNow;

        var approval = new ApprovalRequest(
            Id: "apr-test-1",
            IncidentId: "INC-1",
            Action: new RemediationAction(
                "act-1", "mcp-runtime-ops", "rollback_release", argsJson,
                RiskTier.Tier2ProdMutation, "deploy_release", "{}", "blast", "idem-1", digest),
            PayloadSha256: digest,
            Tier: RiskTier.Tier2ProdMutation,
            Status: ApprovalStatus.Pending,
            RequestedAt: now,
            ExpiresAt: now.AddMinutes(15));
        await state.SaveApprovalAsync(approval);

        // Tampered digest -> 409
        var badDigest = digest[..^1] + (digest.EndsWith('a') ? "b" : "a");
        var badDecision = new ApprovalDecision("apr-test-1", "INC-1", true, badDigest, "alice", "dashboard", now);
        var (badOk, _, badCode) = await state.TryRecordApprovalDecisionAsync(badDecision);
        Assert.False(badOk);
        Assert.Equal(409, badCode);

        // Valid digest -> 200
        var okDecision = badDecision with { PayloadSha256 = digest };
        var (ok, _, okCode) = await state.TryRecordApprovalDecisionAsync(okDecision);
        Assert.True(ok);
        Assert.Equal(200, okCode);

        // Replay -> 409
        var (replayOk, _, replayCode) = await state.TryRecordApprovalDecisionAsync(okDecision);
        Assert.False(replayOk);
        Assert.Equal(409, replayCode);
    }

    private static string IssueRs256Jwt(RSA rsa, string kid, string iss, string sub, DateTimeOffset exp)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT", ["kid"] = kid }.ToJsonString();
        var payload = new JsonObject
        {
            ["iss"] = iss,
            ["sub"] = sub,
            ["exp"] = exp.ToUnixTimeSeconds()
        }.ToJsonString();

        var input = $"{Base64Url(Encoding.UTF8.GetBytes(header))}.{Base64Url(Encoding.UTF8.GetBytes(payload))}";
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{input}.{Base64Url(sig)}";
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
