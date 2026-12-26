using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;
using SentinelOps.Host.Web;
using SentinelOps.Policy;
using SentinelOps.Storage;
using Xunit;

namespace SentinelOps.Web.Tests;

public sealed class WebHostIntegrationTests
{
    [Fact]
    public void TryExtractClerkIssuerDecodesPublishableKeyCleanly()
    {
        var pk = "pk_test_" + Convert.ToBase64String(Encoding.UTF8.GetBytes("heroic-glider-7883.clerk.accounts.dev$")).TrimEnd('=');
        var issuer = WebHostOptions.TryExtractClerkIssuer(pk);
        Assert.Equal("https://heroic-glider-7883.clerk.accounts.dev", issuer);
    }

    [Fact]
    public async Task OfficialJwtBearerEnforcesSignatureExpiryAndOperatorAllowList()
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
                    ["use"] = "sig",
                    ["alg"] = "RS256",
                    ["kid"] = "clerk-kid-1",
                    ["n"] = Base64Url(pub.Modulus!),
                    ["e"] = Base64Url(pub.Exponent!)
                }
            }
        }.ToJsonString();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CLERK_SECRET_KEY"] = "sk_test_dummy",
            ["CLERK_ISSUER"] = "https://heroic-glider-7883.clerk.accounts.dev",
            ["CLERK_JWKS_JSON"] = jwks,
            ["CLERK_OPERATOR_USER_IDS"] = "user_operator_1",
            ["DEMO_FAULT_INJECTION_ENABLED"] = "false"
        });
        builder.AddWebHostServices();
        await using var app = builder.Build();
        app.MapWebHostEndpoints();
        await app.StartAsync();

        var baseUrl = app.Urls.Single();
        using var client = new HttpClient { BaseAddress = new Uri(baseUrl) };

        // Missing header -> 401
        using var missingResp = await client.PostAsync(
            "/api/demo/trigger",
            new StringContent("{\"scenarioId\":\"bad-deploy\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, missingResp.StatusCode);

        // Stranger with valid signature -> 403
        var strangerToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_stranger", DateTimeOffset.UtcNow.AddMinutes(5));
        using var strangerReq = new HttpRequestMessage(HttpMethod.Post, "/api/demo/trigger")
        {
            Content = new StringContent("{\"scenarioId\":\"bad-deploy\"}", Encoding.UTF8, "application/json")
        };
        strangerReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", strangerToken);
        using var strangerResp = await client.SendAsync(strangerReq);
        Assert.Equal(HttpStatusCode.Forbidden, strangerResp.StatusCode);

        // Expired token -> 401
        var expiredToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_operator_1", DateTimeOffset.UtcNow.AddMinutes(-10));
        using var expiredReq = new HttpRequestMessage(HttpMethod.Post, "/api/demo/trigger")
        {
            Content = new StringContent("{\"scenarioId\":\"bad-deploy\"}", Encoding.UTF8, "application/json")
        };
        expiredReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", expiredToken);
        using var expiredResp = await client.SendAsync(expiredReq);
        Assert.Equal(HttpStatusCode.Unauthorized, expiredResp.StatusCode);

        // Authorized operator -> 202 Accepted (background dispatch)
        var validToken = IssueRs256Jwt(rsa, "clerk-kid-1", "https://heroic-glider-7883.clerk.accounts.dev", "user_operator_1", DateTimeOffset.UtcNow.AddMinutes(5));
        using var okReq = new HttpRequestMessage(HttpMethod.Post, "/api/demo/trigger")
        {
            Content = new StringContent("{\"scenarioId\":\"bad-deploy\"}", Encoding.UTF8, "application/json")
        };
        okReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", validToken);
        using var okResp = await client.SendAsync(okReq);
        Assert.Equal(HttpStatusCode.Accepted, okResp.StatusCode);

        await app.StopAsync();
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

    [Fact]
    public async Task CheckoutFaultClientMintsValidEs256JwtAndSendsTrafficBurst()
    {
        var (kid, privatePem, jwksJson) = Es256KeyRing.GenerateKeyPairMaterial("web-fault-test-kid");
        using var verifyRing = Es256KeyRing.FromPinnedJwks(jwksJson);

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CHECKOUT_BASE_URL"] = "https://checkout.test",
                ["SENTINELOPS_JWT_KEY_ID"] = kid,
                ["SENTINELOPS_JWT_PRIVATE_KEY_PEM"] = privatePem,
                ["SENTINELOPS_JWKS_JSON"] = jwksJson,
                ["WEB_JWT_ISSUER"] = "sentinelops-web",
                ["CHECKOUT_JWT_AUDIENCE"] = "sentinelops-checkout",
                ["DEMO_FAULT_TRAFFIC_COUNT"] = "4",
                ["DEMO_FAULT_INJECTION_ENABLED"] = "true"
            })
            .Build();

        var options = new WebHostOptions(config);
        var recorded = new List<(string Method, string Path, string? AuthHeader, string Body)>();
        var submitCount = 0;

        using var handler = new StubHttpMessageHandler(async req =>
        {
            var body = req.Content is null ? string.Empty : await req.Content.ReadAsStringAsync();
            var path = req.RequestUri?.AbsolutePath ?? string.Empty;
            recorded.Add((req.Method.Method, path, req.Headers.Authorization?.ToString(), body));

            if (path == "/ops/faults/inject")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"faultMode\":\"bad-deploy\",\"enabled\":true}", Encoding.UTF8, "application/json")
                };
            }

            if (path == "/api/checkout/submit")
            {
                submitCount++;
                var status = submitCount % 2 == 0 ? HttpStatusCode.InternalServerError : HttpStatusCode.OK;
                return new HttpResponseMessage(status)
                {
                    Content = new StringContent("{}", Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new CheckoutFaultClient(
            new StubHttpClientFactory(handler),
            options,
            NullLogger<CheckoutFaultClient>.Instance);

        var result = await client.InjectAndGenerateTrafficAsync("bad-deploy");

        Assert.True(result.Attempted);
        Assert.True(result.InjectSucceeded);
        Assert.Equal(4, result.TrafficSent);
        Assert.Equal(2, result.ErrorResponses);
        Assert.Equal(5, recorded.Count);

        var injectCall = recorded[0];
        Assert.Equal("POST", injectCall.Method);
        Assert.Equal("/ops/faults/inject", injectCall.Path);
        Assert.NotNull(injectCall.AuthHeader);
        Assert.StartsWith("Bearer ", injectCall.AuthHeader, StringComparison.Ordinal);

        var token = injectCall.AuthHeader["Bearer ".Length..];
        var validation = Es256ServiceJwt.ValidateToken(
            token,
            verifyRing,
            new ServiceJwtValidationOptions("sentinelops-web", "sentinelops-checkout"));
        Assert.True(validation.Succeeded, validation.FailureReason);
        Assert.Equal("svc:sentinelops-web", validation.Principal?.FindFirst("sub")?.Value);
        Assert.Equal("sentinelops-web", validation.Principal?.FindFirst("iss")?.Value);
        Assert.Equal("sentinelops-checkout", validation.Principal?.FindFirst("aud")?.Value);

        using var injectDoc = JsonDocument.Parse(injectCall.Body);
        Assert.Equal("bad-deploy", injectDoc.RootElement.GetProperty("faultMode").GetString());
        Assert.True(injectDoc.RootElement.GetProperty("enabled").GetBoolean());

        for (var i = 1; i <= 4; i++)
        {
            var submitCall = recorded[i];
            Assert.Equal("POST", submitCall.Method);
            Assert.Equal("/api/checkout/submit", submitCall.Path);
            using var submitDoc = JsonDocument.Parse(submitCall.Body);
            Assert.Equal(i % 2 == 0, submitDoc.RootElement.GetProperty("taxExempt").GetBoolean());
            Assert.Equal(2500 + (i * 100), submitDoc.RootElement.GetProperty("amountCents").GetInt32());
            Assert.Equal("EUR", submitDoc.RootElement.GetProperty("currency").GetString());
        }
    }

    private sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request);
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
