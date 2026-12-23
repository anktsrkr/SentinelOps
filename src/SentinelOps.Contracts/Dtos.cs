using System.Text.Json;

namespace SentinelOps.Contracts;

/// <summary>
/// Versioned A2A DataPart DTOs and dashboard wire models.
/// Property names serialize in camelCase matching <c>src/web/src/types/contracts.ts</c>.
/// </summary>
public interface IVersionedContract
{
    string SchemaVersion { get; }
}

public sealed record AlertEnvelope(
    string AlertFingerprint,
    string ServiceName,
    string Severity,
    string Summary,
    DateTimeOffset FiredAt,
    string TraceCorrelationId,
    IReadOnlyDictionary<string, string> Labels,
    string SchemaVersion = ContractValues.CurrentSchemaVersion) : IVersionedContract;

public sealed record IncidentClassification(
    string IncidentId,
    IncidentCategory Category,
    string Severity,
    string Summary,
    string BlastRadius,
    string DedupeRationale,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record EvidenceItem(
    string Source,
    string Query,
    string Summary,
    DateTimeOffset Timestamp,
    string? Url = null);

public sealed record RootCauseReport(
    string IncidentId,
    IncidentCategory Category,
    double Confidence,
    string Summary,
    IReadOnlyList<EvidenceItem> Evidence,
    IReadOnlyList<string> FalsificationChecks,
    string? SuspectCommitSha = null,
    string? SuspectFlagKey = null,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record RemediationAction(
    string ActionId,
    string McpServer,
    string ToolName,
    string ArgumentsJson,
    RiskTier Tier,
    string RollbackToolName,
    string RollbackArgumentsJson,
    string BlastRadiusSummary,
    string IdempotencyKey,
    string PayloadSha256);

public sealed record RemediationPlan(
    string IncidentId,
    string SkillName,
    string SkillVersion,
    string Rationale,
    IReadOnlyList<RemediationAction> Actions,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record ApprovalRequest(
    string Id,
    string IncidentId,
    RemediationAction Action,
    string PayloadSha256,
    RiskTier Tier,
    ApprovalStatus Status,
    DateTimeOffset RequestedAt,
    DateTimeOffset ExpiresAt,
    string? DecidedBy = null,
    string? DecisionChannel = null,
    string? Rationale = null,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record ApprovalDecision(
    string ApprovalId,
    string IncidentId,
    bool Approved,
    string PayloadSha256,
    string Actor,
    string Channel,
    DateTimeOffset DecidedAt,
    string? Rationale = null,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record VerificationRequest(
    string IncidentId,
    string ServiceName,
    string ActionId,
    int SoakWindowSeconds,
    double MaxErrorRatePct,
    double MaxP95LatencyMs,
    string? TraceCorrelationId = null,
    string SchemaVersion = ContractValues.CurrentSchemaVersion) : IVersionedContract;

public sealed record VerificationResult(
    string IncidentId,
    bool SloRecovered,
    double ErrorRatePct,
    double P95LatencyMs,
    string Summary,
    string? PostmortemMarkdown = null,
    string? GrafanaAnnotationUrl = null,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record SseEvent(
    string EventId,
    string IncidentId,
    string Type,
    IncidentStatus Stage,
    IReadOnlyDictionary<string, JsonElement> Payload,
    DateTimeOffset Timestamp,
    string SchemaVersion = ContractValues.CurrentSchemaVersion,
    string? TraceCorrelationId = null) : IVersionedContract;

public sealed record AgentCardStatus(
    string AgentId,
    string DisplayName,
    string EndpointUrl,
    string SignatureAlg,
    string KeyId,
    bool Verified,
    IReadOnlyList<string> Extensions,
    int TaskCount,
    string LastTaskState,
    string? JwksUrl = null,
    DateTimeOffset? LastSignedAt = null,
    string? SampleProtoJson = null);

public sealed record PolicyAuditEntry(
    string Id,
    string IncidentId,
    string AgentId,
    string McpServer,
    string ToolName,
    RiskTier Tier,
    PolicyVerdict Verdict,
    string ArgsRedactedJson,
    string IdempotencyKey,
    long LatencyMs,
    int TokensUsed,
    DateTimeOffset Timestamp);

public sealed record IncidentDagNode(
    string Id,
    string Kind,
    string Label,
    string Subtitle,
    string State,
    string? Meta = null,
    long? LatencyMs = null,
    RiskTier? Tier = null);

public sealed record IncidentDagEdge(
    string Id,
    string Source,
    string Target,
    string? Label = null,
    bool? Active = null,
    bool? Completed = null);

public sealed record IncidentRecord(
    string Id,
    string Title,
    IncidentStatus Status,
    IncidentCategory Category,
    string Severity,
    string ServiceName,
    DateTimeOffset StartedAt,
    int TokensUsed,
    int TokenBudget,
    AlertEnvelope Alert,
    IReadOnlyList<IncidentDagNode> DagNodes,
    IReadOnlyList<IncidentDagEdge> DagEdges,
    IReadOnlyList<SseEvent> Timeline,
    string? ScenarioId = null,
    DateTimeOffset? ResolvedAt = null,
    double? MttrSeconds = null,
    IncidentClassification? Classification = null,
    RootCauseReport? RootCause = null,
    RemediationPlan? Plan = null,
    ApprovalRequest? Approval = null,
    VerificationResult? Verification = null,
    string? PrUrl = null);

public sealed record DashboardSummary(
    int ActiveIncidents,
    int ResolvedCount,
    double MedianMttrSeconds,
    double AutoContainedPct,
    int TokensUsedTotal,
    int HookDeniesCount,
    int PendingApprovals);

public sealed record DashboardSnapshot(
    IReadOnlyList<IncidentRecord> Incidents,
    IReadOnlyList<AgentCardStatus> Agents,
    IReadOnlyList<PolicyAuditEntry> AuditLog,
    DashboardSummary Summary);
