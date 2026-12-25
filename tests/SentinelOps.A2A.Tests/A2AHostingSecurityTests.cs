using System.Security.Claims;
using A2A;
using Microsoft.Extensions.Configuration;
using SentinelOps.A2A.Hosting;
using Xunit;

namespace SentinelOps.A2A.Tests;

public sealed class A2AHostingSecurityTests
{
    private static AgentCard CreateTestCard(string name = "sentinelops-triage") => new()
    {
        Name = name,
        Description = "Test card",
        Version = "1.0.0",
        SupportedInterfaces =
        [
            new AgentInterface
            {
                Url = "https://sentinelops-agents.flyasp.net/a2a/triage",
                ProtocolBinding = "JSONRPC"
            }
        ],
        DefaultInputModes = ["application/json"],
        DefaultOutputModes = ["application/json"],
        Capabilities = new AgentCapabilities
        {
            Extensions = [.. SentinelOpsA2AExtensions.CreateDefaultExtensions()]
        },
        Skills = []
    };

    [Fact]
    public async Task AgentCardSignVerifySucceedsAndRejectsTamperOrUnknownKid()
    {
        var (kid, privatePem, publicJwks) = Es256KeyRing.GenerateKeyPairMaterial("test-es256-01");
        using var signer = Es256KeyRing.FromPemAndJwks(kid, privatePem, publicJwks);
        using var verifier = Es256KeyRing.FromPinnedJwks(publicJwks);
        using var wrongRing = Es256KeyRing.FromPinnedJwks(Es256KeyRing.GenerateKeyPairMaterial("other-kid").PublicJwksJson);

        var card = CreateTestCard();
        signer.SignAgentCard(card);

        var verified = await verifier.VerifyAgentCardAsync(card);
        Assert.True(verified.IsVerified);
        Assert.Equal("test-es256-01", verified.KeyId);
        Assert.Equal("ES256", verified.Algorithm);

        // Unknown kid rejected by pinned JWKS (never auto-fetches jku)
        var rejectedUnknownKid = await wrongRing.VerifyAgentCardAsync(card);
        Assert.False(rejectedUnknownKid.IsVerified);

        // Tampered card rejected
        card.Description = "Tampered description";
        var rejectedTamper = await verifier.VerifyAgentCardAsync(card);
        Assert.False(rejectedTamper.IsVerified);
    }

    [Fact]
    public void ServiceJwtRoundtripAndRejectsExpiryWrongAudienceWrongIssuerAndUnknownKid()
    {
        var (kid, privatePem, publicJwks) = Es256KeyRing.GenerateKeyPairMaterial("jwt-kid-1");
        using var issuerRing = Es256KeyRing.FromPemAndJwks(kid, privatePem, publicJwks);
        using var trustedRing = Es256KeyRing.FromPinnedJwks(publicJwks);
        using var untrustedRing = Es256KeyRing.FromPinnedJwks(Es256KeyRing.GenerateKeyPairMaterial("jwt-kid-2").PublicJwksJson);

        var now = new DateTimeOffset(2026, 12, 23, 0, 0, 0, TimeSpan.Zero);
        var token = Es256ServiceJwt.IssueToken(
            issuerRing,
            issuer: "sentinelops-web",
            audience: "sentinelops-agents",
            subject: "svc:web",
            lifetime: TimeSpan.FromMinutes(5),
            extraClaims: new Dictionary<string, string> { ["scope"] = "a2a:invoke" },
            now: now);

        var validOptions = new ServiceJwtValidationOptions("sentinelops-web", "sentinelops-agents", ClockSkew: TimeSpan.FromSeconds(10));
        var ok = Es256ServiceJwt.ValidateToken(token, trustedRing, validOptions, now.AddMinutes(1));
        Assert.True(ok.Succeeded);
        Assert.Equal("svc:web", ok.Principal?.FindFirst("sub")?.Value);
        Assert.Equal("a2a:invoke", ok.Principal?.FindFirst("scope")?.Value);

        var expired = Es256ServiceJwt.ValidateToken(token, trustedRing, validOptions, now.AddMinutes(10));
        Assert.False(expired.Succeeded);
        Assert.Contains("expired", expired.FailureReason, StringComparison.OrdinalIgnoreCase);

        var wrongAud = Es256ServiceJwt.ValidateToken(
            token,
            trustedRing,
            new ServiceJwtValidationOptions("sentinelops-web", "sentinelops-mcp"),
            now);
        Assert.False(wrongAud.Succeeded);
        Assert.Contains("audience", wrongAud.FailureReason, StringComparison.OrdinalIgnoreCase);

        var wrongIss = Es256ServiceJwt.ValidateToken(
            token,
            trustedRing,
            new ServiceJwtValidationOptions("attacker", "sentinelops-agents"),
            now);
        Assert.False(wrongIss.Succeeded);

        var wrongKid = Es256ServiceJwt.ValidateToken(token, untrustedRing, validOptions, now);
        Assert.False(wrongKid.Succeeded);
        Assert.Contains("kid", wrongKid.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ManagedBouncyCastleEs256SigningVerifiesAgainstNativeEcdsaJwks()
    {
        var (kid, privatePem, publicJwks) = Es256KeyRing.GenerateKeyPairMaterial("managed-kid-1");
        using var managedIssuer = Es256KeyRing.FromPemAndJwks(kid, privatePem, publicJwks, preferManagedSigning: true);
        using var trustedRing = Es256KeyRing.FromPinnedJwks(publicJwks);
        using var wrongRing = Es256KeyRing.FromPinnedJwks(Es256KeyRing.GenerateKeyPairMaterial("other-kid").PublicJwksJson);

        Assert.True(managedIssuer.HasSigningKey);

        var now = new DateTimeOffset(2026, 12, 25, 0, 0, 0, TimeSpan.Zero);
        var token = Es256ServiceJwt.IssueToken(
            managedIssuer,
            issuer: "sentinelops-mcp",
            audience: "sentinelops-checkout",
            subject: "mcp-runtime-ops",
            lifetime: TimeSpan.FromMinutes(2),
            now: now);

        var ok = Es256ServiceJwt.ValidateToken(
            token,
            trustedRing,
            new ServiceJwtValidationOptions("sentinelops-mcp", "sentinelops-checkout"),
            now.AddSeconds(30));
        Assert.True(ok.Succeeded, ok.FailureReason);
        Assert.Equal("mcp-runtime-ops", ok.Principal?.FindFirst("sub")?.Value);
        Assert.Equal("managed-kid-1", ok.Principal?.FindFirst("kid")?.Value);

        var rejected = Es256ServiceJwt.ValidateToken(
            token,
            wrongRing,
            new ServiceJwtValidationOptions("sentinelops-mcp", "sentinelops-checkout"),
            now);
        Assert.False(rejected.Succeeded);
    }

    [Fact]
    public async Task ManagedBouncyCastleSignAgentCardVerifiesAgainstNativeEcdsaJwks()
    {
        var (kid, privatePem, publicJwks) = Es256KeyRing.GenerateKeyPairMaterial("managed-card-kid-1");
        using var managedSigner = Es256KeyRing.FromPemAndJwks(kid, privatePem, publicJwks, preferManagedSigning: true);
        using var nativeVerifier = Es256KeyRing.FromPinnedJwks(publicJwks);
        using var wrongVerifier = Es256KeyRing.FromPinnedJwks(Es256KeyRing.GenerateKeyPairMaterial("other-card-kid").PublicJwksJson);

        var card = CreateTestCard("sentinelops-diagnostics");
        var sig = managedSigner.SignAgentCard(card);
        Assert.NotNull(sig);
        Assert.NotEmpty(sig.Signature);

        var verified = await nativeVerifier.VerifyAgentCardAsync(card);
        Assert.True(verified.IsVerified);
        Assert.Equal("managed-card-kid-1", verified.KeyId);
        Assert.Equal("ES256", verified.Algorithm);

        var wrongResult = await wrongVerifier.VerifyAgentCardAsync(card);
        Assert.False(wrongResult.IsVerified);

        card.Description = "Tampered card";
        var tamperedResult = await nativeVerifier.VerifyAgentCardAsync(card);
        Assert.False(tamperedResult.IsVerified);
    }

    [Fact]
    public async Task TaskAuthorizationIsolatesPrincipalsAndFailsClosedUnauthenticated()
    {
        var store = new InMemoryTaskStore();
        var ownership = new InMemoryTaskOwnershipRegistry();

        var alicePrincipal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "svc:alice")], "Es256"));
        var bobPrincipal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "svc:bob")], "Es256"));
        var anonPrincipal = new ClaimsPrincipal(new ClaimsIdentity());

        var aliceAuth = new PrincipalTaskAuthorization(alicePrincipal, ownership);
        var bobAuth = new PrincipalTaskAuthorization(bobPrincipal, ownership);
        var anonAuth = new PrincipalTaskAuthorization(anonPrincipal, ownership);

        Assert.False(anonAuth.IsAuthenticated);

        await store.SaveTaskAsync("task-a1", new AgentTask
        {
            Id = "task-a1",
            ContextId = "ctx-1",
            Status = new global::A2A.TaskStatus { State = TaskState.Completed, Timestamp = DateTimeOffset.UtcNow }
        });
        await store.SaveTaskAsync("task-b1", new AgentTask
        {
            Id = "task-b1",
            ContextId = "ctx-2",
            Status = new global::A2A.TaskStatus { State = TaskState.Working, Timestamp = DateTimeOffset.UtcNow }
        });

        await aliceAuth.OnTaskCreatedAsync("task-a1");
        await bobAuth.OnTaskCreatedAsync("task-b1");

        // Owner allowed
        await aliceAuth.AuthorizeAsync("task-a1", A2ATaskOperation.Get);

        // Cross-principal denied with TaskNotFound
        var crossEx = await Assert.ThrowsAsync<A2AException>(
            () => bobAuth.AuthorizeAsync("task-a1", A2ATaskOperation.Get).AsTask());
        Assert.Equal(A2AErrorCode.TaskNotFound, crossEx.ErrorCode);

        // Unauthenticated fails closed
        await Assert.ThrowsAsync<A2AException>(() => anonAuth.OnTaskCreatedAsync("task-x").AsTask());
        await Assert.ThrowsAsync<A2AException>(() => anonAuth.AuthorizeAsync("task-a1", A2ATaskOperation.Get).AsTask());

        var aliceList = await aliceAuth.ListTasksAsync(store, new ListTasksRequest());
        Assert.Single(aliceList.Tasks);
        Assert.Equal("task-a1", aliceList.Tasks[0].Id);

        var anonList = await anonAuth.ListTasksAsync(store, new ListTasksRequest());
        Assert.Empty(anonList.Tasks);
        Assert.Equal(0, anonList.TotalSize);
    }

    [Fact]
    public void ExtensionsAndGrpcFeatureFlagAreRegisteredProperly()
    {
        var extensions = SentinelOpsA2AExtensions.CreateDefaultExtensions();
        Assert.Contains(extensions, e => e.Uri == SentinelOpsA2AExtensions.RiskAttestationUri);
        Assert.Contains(extensions, e => e.Uri == SentinelOpsA2AExtensions.RollbackPlanUri);

        var disabledConfig = new ConfigurationBuilder().Build();
        var enabledConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["A2A:EnableGrpc"] = "true" })
            .Build();

        Assert.False(SentinelOpsA2AExtensions.IsGrpcEnabled(disabledConfig));
        Assert.True(SentinelOpsA2AExtensions.IsGrpcEnabled(enabledConfig));
    }
}
