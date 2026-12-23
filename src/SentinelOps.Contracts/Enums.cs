using System.Text.Json.Serialization;

namespace SentinelOps.Contracts;

/// <summary>
/// Risk classification for MCP tools. Serialized as integer <c>0</c>, <c>1</c>, or <c>2</c>
/// to match <c>RiskTier = 0 | 1 | 2</c> in <c>src/web/src/types/contracts.ts</c>.
/// </summary>
public enum RiskTier
{
    Tier0ReadOnly = 0,
    Tier1Reversible = 1,
    Tier2ProdMutation = 2
}

[JsonConverter(typeof(JsonStringEnumConverter<IncidentCategory>))]
public enum IncidentCategory
{
    Unknown,
    DeployRegression,
    CodeException,
    ConfigResourceDegradation
}

[JsonConverter(typeof(JsonStringEnumConverter<IncidentStatus>))]
public enum IncidentStatus
{
    AlertReceived,
    Suppressed,
    Triaging,
    Diagnosing,
    Planning,
    AwaitingApproval,
    Executing,
    Verifying,
    RollingBack,
    Resolved,
    Postmortem,
    EscalatedHuman
}

[JsonConverter(typeof(JsonStringEnumConverter<ApprovalStatus>))]
public enum ApprovalStatus
{
    Pending,
    Approved,
    Rejected,
    Expired
}

[JsonConverter(typeof(JsonStringEnumConverter<PolicyVerdict>))]
public enum PolicyVerdict
{
    Allow,
    BlockForApproval,
    DenyUnknownTool,
    DenyBudget
}

public static class ContractValues
{
    public const string CurrentSchemaVersion = "1.0";

    public static class Severity
    {
        public const string Critical = "critical";
        public const string Warning = "warning";
        public const string Info = "info";
    }

    public static class ScenarioId
    {
        public const string BadDeploy = "bad-deploy";
        public const string CodeBug = "code-bug";
        public const string PoolExhaustion = "pool-exhaustion";
    }

    public static class EvidenceSource
    {
        public const string Prometheus = "prometheus";
        public const string Loki = "loki";
        public const string Tempo = "tempo";
        public const string Git = "git";
        public const string Runtime = "runtime";
    }

    public static class DecisionChannel
    {
        public const string Dashboard = "dashboard";
        public const string Slack = "slack";
    }

    public static class DagNodeKind
    {
        public const string Alert = "alert";
        public const string Workflow = "workflow";
        public const string A2A = "a2a";
        public const string Mcp = "mcp";
        public const string Skill = "skill";
        public const string Approval = "approval";
        public const string Verify = "verify";
    }

    public static class DagNodeState
    {
        public const string Idle = "idle";
        public const string Active = "active";
        public const string Completed = "completed";
        public const string Waiting = "waiting";
        public const string Denied = "denied";
        public const string Failed = "failed";
    }

    public static class SseEventType
    {
        public const string AlertReceived = "alert.received";
        public const string StageStarted = "stage.started";
        public const string StageCompleted = "stage.completed";
        public const string A2AMessage = "a2a.message";
        public const string McpCall = "mcp.call";
        public const string ApprovalRequested = "approval.requested";
        public const string ApprovalDecided = "approval.decided";
        public const string VerificationSoak = "verification.soak";
        public const string IncidentResolved = "incident.resolved";
        public const string IncidentEscalated = "incident.escalated";
        public const string PolicyAudit = "policy.audit";
    }
}
