using System.Security.Cryptography;
using A2A;
using Microsoft.Agents.AI;
using Xunit;

namespace SentinelOps.Smoke.Tests;

public sealed class HybridSdkAssemblyTests
{
    [Fact]
    public async Task A2APreview5SigningAndVerificationTypesLoadAndSignAgentCard()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var card = new AgentCard
        {
            Name = "sentinelops-smoke-agent",
            Description = "Hybrid SDK verification card",
            Version = "1.0.0",
            SupportedInterfaces =
            [
                new AgentInterface
                {
                    Url = "https://sentinelops-agents.flyasp.net/a2a/smoke",
                    ProtocolBinding = "JSONRPC"
                }
            ],
            DefaultInputModes = ["text/plain"],
            DefaultOutputModes = ["text/plain"],
            Capabilities = new AgentCapabilities(),
            Skills = []
        };

        var signature = AgentCardSigning.Sign(card, ecdsa, keyId: "smoke-key-1");
        Assert.NotNull(signature);
        Assert.NotEmpty(card.Signatures!);

        AgentCardKeyResolver resolver = (req, _) =>
            ValueTask.FromResult<AgentCardKey?>(
                string.Equals(req.KeyId, "smoke-key-1", StringComparison.Ordinal) ? ecdsa : null);

        var policy = new AgentCardVerificationPolicy(resolver);
        Assert.NotNull(policy);
        Assert.Contains("ES256", AgentCardSigning.SupportedAlgorithms);

        var result = await AgentCardSigning.VerifyAsync(card, resolver);
        Assert.True(result.IsVerified);
        Assert.Equal("smoke-key-1", result.KeyId);
        Assert.Equal("ES256", result.Algorithm);
    }

    [Fact]
    public void MicrosoftAgentsAIAndA2AAdapterAssembliesLoad()
    {
        var aiAgentType = typeof(AIAgent);
        var a2aAssembly = typeof(AgentCardSigning).Assembly;
        var mafA2aType = Type.GetType("Microsoft.Agents.AI.A2A.A2AAgent, Microsoft.Agents.AI.A2A");

        Assert.NotNull(aiAgentType);
        Assert.Equal("A2A", a2aAssembly.GetName().Name);
        Assert.StartsWith("1.0.0", a2aAssembly.GetName().Version?.ToString() ?? string.Empty, StringComparison.Ordinal);
        Assert.NotNull(mafA2aType);
    }
}
