using System.Collections.Concurrent;
using A2A;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;

namespace SentinelOps.Host.Agents;

public sealed record AgentDefinition(
    string RouteKey,
    string AgentId,
    string DisplayName,
    string Description,
    string SkillId,
    string SkillName);

/// <summary>
/// Builds, ES256-signs (with automatic BouncyCastle fallback on IIS), and verifies
/// the 5 SentinelOps specialist A2A <see cref="AgentCard"/>s.
/// </summary>
public sealed class AgentCardCatalog
{
    public static readonly IReadOnlyList<AgentDefinition> Definitions =
    [
        new("triage", "a2a-triage", "Triage Classifier", "Deduplicates alerts and classifies incident category, severity, and blast radius.", "triage-classify", "Incident Triage Classification"),
        new("diagnostics", "a2a-diagnostics", "Diagnostics Investigator", "Correlates Prometheus metrics, Loki logs, Tempo traces, and GitHub commit diffs.", "diagnostics-rca", "Root Cause Analysis"),
        new("remediation", "a2a-remediation", "Remediation Planner", "Selects versioned SKILL.md playbooks and prepares risk-tiered remediation plans with canonical SHA-256 digests.", "remediation-plan", "Remediation Planning"),
        new("verification", "a2a-verification", "Verification Soak", "Evaluates SLO error rate and p95 latency recovery after remediation execution.", "slo-verify", "SLO Verification Soak"),
        new("postmortem", "a2a-postmortem", "Blameless Postmortem", "Authors structured blameless incident summaries and notifies incident channels.", "postmortem-write", "Blameless Postmortem Generation")
    ];

    private readonly Dictionary<string, AgentCard> _cards = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AgentDefinition> _defs = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _taskCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _lastStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _verified = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _keyId;
    private readonly DateTimeOffset _signedAt;

    public AgentCardCatalog(AgentsHostOptions options, AgentsAuthState authState)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authState);

        _keyId = authState.SigningKeyRing?.ActiveKeyId ?? "unsigned";
        _signedAt = DateTimeOffset.UtcNow;

        var extensions = SentinelOpsA2AExtensions.CreateDefaultExtensions();
        foreach (var def in Definitions)
        {
            _defs[def.RouteKey] = def;
            _defs[def.AgentId] = def;
            _taskCounts[def.AgentId] = 0;
            _lastStates[def.AgentId] = "completed";

            var card = new AgentCard
            {
                Name = def.AgentId,
                Description = def.Description,
                Version = ContractValues.CurrentSchemaVersion,
                SupportedInterfaces =
                [
                    new AgentInterface
                    {
                        Url = $"{options.AgentsBaseUrl}/a2a/{def.RouteKey}",
                        ProtocolBinding = "JSONRPC"
                    }
                ],
                DefaultInputModes = ["application/json", "text/plain"],
                DefaultOutputModes = ["application/json", "text/plain"],
                Capabilities = new AgentCapabilities
                {
                    Streaming = false,
                    PushNotifications = false,
                    Extensions = [.. extensions]
                },
                Skills =
                [
                    new AgentSkill
                    {
                        Id = def.SkillId,
                        Name = def.SkillName,
                        Description = def.Description,
                        Tags = ["sentinelops", "sre", def.RouteKey]
                    }
                ]
            };

            var isVerified = false;
            if (authState.IsSigningConfigured)
            {
                authState.SigningKeyRing!.SignAgentCard(card);
                if (authState.IsInboundConfigured)
                {
                    var verifyTask = authState.TrustedKeyRing!.VerifyAgentCardAsync(card);
                    isVerified = verifyTask.GetAwaiter().GetResult().IsVerified;
                }
                else
                {
                    isVerified = true;
                }
            }

            _cards[def.RouteKey] = card;
            _verified[def.AgentId] = isVerified;
        }
    }

    public bool TryGetCard(string routeKey, out AgentCard card) =>
        _cards.TryGetValue(routeKey, out card!);

    public bool TryGetDefinition(string routeKey, out AgentDefinition definition) =>
        _defs.TryGetValue(routeKey, out definition!);

    public void RecordTask(string agentId, string state)
    {
        _taskCounts.AddOrUpdate(agentId, 1, (_, count) => count + 1);
        _lastStates[agentId] = state;
    }

    public IReadOnlyList<AgentCardStatus> GetStatuses(AgentsHostOptions options)
    {
        var extUris = SentinelOpsA2AExtensions.CreateDefaultExtensions().Select(e => e.Uri).ToArray();
        return Definitions.Select(def => new AgentCardStatus(
            AgentId: def.AgentId,
            DisplayName: def.DisplayName,
            EndpointUrl: $"{options.AgentsBaseUrl}/a2a/{def.RouteKey}",
            SignatureAlg: "ES256",
            KeyId: _keyId,
            Verified: _verified.GetValueOrDefault(def.AgentId, false),
            Extensions: extUris,
            TaskCount: _taskCounts.GetValueOrDefault(def.AgentId, 0),
            LastTaskState: _lastStates.GetValueOrDefault(def.AgentId, "completed"),
            JwksUrl: null,
            LastSignedAt: _signedAt)).ToArray();
    }
}
