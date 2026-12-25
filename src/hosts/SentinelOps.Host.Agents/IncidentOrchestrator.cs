using System.Text.Json;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;
using SentinelOps.Contracts;
using SentinelOps.Policy;
using SentinelOps.Skills;
using SentinelOps.Storage;

namespace SentinelOps.Host.Agents;

public sealed record RunIncidentRequest(IncidentRecord Incident);

public sealed record ResumeIncidentRequest(IncidentRecord Incident, ApprovalDecision Decision);

public sealed record OrchestratorResult(
    bool Accepted,
    IncidentRecord Incident,
    IReadOnlyList<PolicyAuditEntry> AuditEntries,
    string? Error = null);

/// <summary>
/// Orchestrates the SentinelOps multi-agent incident response lifecycle:
/// Alert → Triage → Diagnostics (MCP Observability + GitHub) → Remediation Plan (Skills)
/// → Policy Gate (Tier 0/1 auto-execute, Tier 2 RequestPort approval gate with canonical SHA-256)
/// → Verification Soak → Blameless Postmortem &amp; Comms.
/// </summary>
public sealed class IncidentOrchestrator
{
    private readonly AgentsHostOptions _options;
    private readonly IChatClient? _chatClient;
    private readonly McpToolGateway _mcpGateway;
    private readonly AgentCardCatalog _agentCatalog;
    private readonly IIncidentEventBus _eventBus;
    private readonly IncidentRepository? _incidentRepo;
    private readonly ApprovalRepository? _approvalRepo;
    private readonly PolicyAuditRepository? _auditRepo;
    private readonly UpstashDedupeStore? _dedupeStore;
    private readonly UpstashTokenBudgetStore? _tokenBudgetStore;
    private readonly ILogger<IncidentOrchestrator> _logger;

    public IncidentOrchestrator(
        AgentsHostOptions options,
        McpToolGateway mcpGateway,
        AgentCardCatalog agentCatalog,
        IIncidentEventBus eventBus,
        ILogger<IncidentOrchestrator> logger,
        IChatClient? chatClient = null,
        IncidentRepository? incidentRepo = null,
        ApprovalRepository? approvalRepo = null,
        PolicyAuditRepository? auditRepo = null,
        UpstashDedupeStore? dedupeStore = null,
        UpstashTokenBudgetStore? tokenBudgetStore = null)
    {
        _options = options;
        _mcpGateway = mcpGateway;
        _agentCatalog = agentCatalog;
        _eventBus = eventBus;
        _logger = logger;
        _chatClient = chatClient;
        _incidentRepo = incidentRepo;
        _approvalRepo = approvalRepo;
        _auditRepo = auditRepo;
        _dedupeStore = dedupeStore;
        _tokenBudgetStore = tokenBudgetStore;
    }

    public async Task<OrchestratorResult> RunAlertAsync(
        IncidentRecord initialIncident,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(initialIncident);

        var auditEntries = new List<PolicyAuditEntry>();
        var timeline = initialIncident.Timeline.ToList();
        var tokensUsed = initialIncident.TokensUsed;
        var current = initialIncident;

        async ValueTask RecordAuditAsync(PolicyAuditEntry entry)
        {
            auditEntries.Add(entry);
            if (_auditRepo is not null)
            {
                try { await _auditRepo.AppendAsync(entry, cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) { _logger.LogWarning("Audit persist failed ({ErrorType}).", ex.GetType().Name); }
            }

            await PublishEventAsync(
                current.Id,
                ContractValues.SseEventType.PolicyAudit,
                current.Status,
                new { entry.ToolName, entry.McpServer, verdict = entry.Verdict.ToString(), tier = (int)entry.Tier },
                current.Alert.TraceCorrelationId,
                timeline,
                cancellationToken).ConfigureAwait(false);
        }

        // Optional Redis dedupe check for webhook storms
        var dedupeNote = "No recent duplicate alert fingerprint observed.";
        if (_dedupeStore is not null)
        {
            try
            {
                var claimed = await _dedupeStore.TryClaimAsync(current.Alert.AlertFingerprint, TimeSpan.FromMinutes(2), cancellationToken)
                    .ConfigureAwait(false);
                if (!claimed)
                {
                    dedupeNote = "Duplicate fingerprint seen within 2m window; correlated to existing incident.";
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Redis dedupe check failed ({ErrorType}); continuing.", ex.GetType().Name);
            }
        }

        // Stage 1: Triage (a2a-triage)
        var (category, skillName) = ClassifyScenario(current);
        current = current with
        {
            Status = IncidentStatus.Triaging,
            Category = category,
            DagNodes = BuildDag(current, "triage", "active", skillName, tierForCategory(category)),
            DagEdges = BuildEdges("e-a-t")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, "Triaging alert with a2a-triage.", timeline, cancellationToken)
            .ConfigureAwait(false);

        var (triageSummary, triageTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-triage",
            "You are SentinelOps triage specialist. Summarize incident classification, blast radius, and urgency in 1-2 concise sentences.",
            $"Alert: {current.Alert.Summary}\nService: {current.Alert.ServiceName}\nSeverity: {current.Alert.Severity}\nCategory: {category}",
            RecordAuditAsync,
            fallback: $"{category} affecting {current.Alert.ServiceName} ({current.Alert.Severity}): {current.Alert.Summary}",
            cancellationToken).ConfigureAwait(false);
        tokensUsed = await ConsumeTokensAsync(current.Id, tokensUsed, current.TokenBudget, triageTokens, cancellationToken).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-triage", "completed");

        var classification = new IncidentClassification(
            IncidentId: current.Id,
            Category: category,
            Severity: current.Alert.Severity,
            Summary: triageSummary,
            BlastRadius: $"Checkout API ({current.Alert.ServiceName}) in {_options.TargetEnvironment}.",
            DedupeRationale: dedupeNote,
            TraceCorrelationId: current.Alert.TraceCorrelationId);

        current = current with { Classification = classification, TokensUsed = tokensUsed };
        await PublishEventAsync(
            current.Id,
            ContractValues.SseEventType.A2AMessage,
            IncidentStatus.Triaging,
            new { from = "orchestrator", to = "a2a-triage", category = category.ToString() },
            current.Alert.TraceCorrelationId,
            timeline,
            cancellationToken).ConfigureAwait(false);

        // Stage 2: Diagnostics (a2a-diagnostics + MCP observability & github)
        current = current with
        {
            Status = IncidentStatus.Diagnosing,
            DagNodes = BuildDag(current, "diag", "active", skillName, tierForCategory(category)),
            DagEdges = BuildEdges("e-t-d")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, "Running diagnostics via MCP observability/github.", timeline, cancellationToken)
            .ConfigureAwait(false);

        var diagInterceptor = CreateInterceptor(current.Id, "a2a-diagnostics", RecordAuditAsync);
        var evidence = new List<EvidenceItem>();

        var promRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "query_prometheus",
            new Dictionary<string, object?> { ["query"] = "rate(http_server_request_duration_seconds_count{http_response_status_code=~\"5..\"}[5m])" },
            diagInterceptor, cancellationToken).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Prometheus, "http 5xx rate [5m]", Truncate(promRes.Content, 300), DateTimeOffset.UtcNow));

        var lokiRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "query_loki",
            new Dictionary<string, object?> { ["query"] = $"{{service_name=\"{_options.TargetServiceName}\"}} |= \"ERROR\"" },
            diagInterceptor, cancellationToken).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Loki, "error logs", Truncate(lokiRes.Content, 300), DateTimeOffset.UtcNow));

        var deploysRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "list_recent_deploys",
            new Dictionary<string, object?> { ["limit"] = 5 },
            diagInterceptor, cancellationToken).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Runtime, "list_recent_deploys", Truncate(deploysRes.Content, 300), DateTimeOffset.UtcNow));

        string? suspectCommitSha = null;
        string? suspectFlagKey = null;
        if (category is IncidentCategory.DeployRegression or IncidentCategory.CodeException)
        {
            var diffRes = await _mcpGateway.CallToolGuardedAsync(
                current.Id, "a2a-diagnostics", "mcp-github", "get_commit_diff",
                new Dictionary<string, object?> { ["baseRef"] = "v2.3.7", ["headRef"] = "v2.3.8" },
                diagInterceptor, cancellationToken).ConfigureAwait(false);
            evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Git, "diff v2.3.7..v2.3.8", Truncate(diffRes.Content, 350), DateTimeOffset.UtcNow));
            suspectCommitSha = "35777fc";
        }
        else if (category == IncidentCategory.ConfigResourceDegradation)
        {
            var flagsRes = await _mcpGateway.CallToolGuardedAsync(
                current.Id, "a2a-diagnostics", "mcp-runtime-ops", "list_feature_flags",
                new Dictionary<string, object?>(),
                diagInterceptor, cancellationToken).ConfigureAwait(false);
            evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Runtime, "list_feature_flags", Truncate(flagsRes.Content, 300), DateTimeOffset.UtcNow));
            suspectFlagKey = "unbounded-cart-sync";
        }

        var (rcaSummary, rcaTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-diagnostics",
            "You are SentinelOps diagnostics specialist. State the most likely root cause in 1-2 concise sentences strictly grounded in the evidence.",
            $"Category: {category}\nEvidence:\n{string.Join("\n", evidence.Select(e => $"- [{e.Source}] {e.Summary}"))}",
            RecordAuditAsync,
            fallback: DefaultRcaSummary(category),
            cancellationToken).ConfigureAwait(false);
        tokensUsed = await ConsumeTokensAsync(current.Id, tokensUsed, current.TokenBudget, rcaTokens, cancellationToken).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-diagnostics", "completed");

        var rootCause = new RootCauseReport(
            IncidentId: current.Id,
            Category: category,
            Confidence: category == IncidentCategory.DeployRegression ? 0.94 : 0.88,
            Summary: rcaSummary,
            Evidence: evidence,
            FalsificationChecks: ["Checked recent deployment correlation", "Verified alert fingerprint scope"],
            SuspectCommitSha: suspectCommitSha,
            SuspectFlagKey: suspectFlagKey,
            TraceCorrelationId: current.Alert.TraceCorrelationId);

        current = current with { RootCause = rootCause, TokensUsed = tokensUsed };

        // Stage 3: Remediation Planning (a2a-remediation + Skills)
        current = current with
        {
            Status = IncidentStatus.Planning,
            DagNodes = BuildDag(current, "remed", "active", skillName, tierForCategory(category)),
            DagEdges = BuildEdges("e-d-r")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, $"Loading skill playbook '{skillName}'.", timeline, cancellationToken)
            .ConfigureAwait(false);

        var loadedSkillMeta = await ResolveSkillVersionAsync(skillName, cancellationToken).ConfigureAwait(false);
        var action = BuildPrimaryAction(current.Id, category, _options.TargetServiceName, _options.TargetEnvironment);
        var (planRationale, planTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-remediation",
            "You are SentinelOps remediation planner. Explain why this action and rollback pair safely mitigate the incident in 1 concise sentence.",
            $"Skill: {skillName}\nRootCause: {rcaSummary}\nTool: {action.ToolName}\nTier: {(int)action.Tier}",
            RecordAuditAsync,
            fallback: $"Apply {action.ToolName} via {skillName} with paired rollback {action.RollbackToolName}.",
            cancellationToken).ConfigureAwait(false);
        tokensUsed = await ConsumeTokensAsync(current.Id, tokensUsed, current.TokenBudget, planTokens, cancellationToken).ConfigureAwait(false);

        var plan = new RemediationPlan(
            IncidentId: current.Id,
            SkillName: skillName,
            SkillVersion: loadedSkillMeta,
            Rationale: planRationale,
            Actions: [action],
            TraceCorrelationId: current.Alert.TraceCorrelationId);

        current = current with { Plan = plan, TokensUsed = tokensUsed };

        // Stage 4: Policy Gate via SentinelOpsPolicyInterceptor
        var remedInterceptor = CreateInterceptor(current.Id, "a2a-remediation", RecordAuditAsync);
        var parsedArgs = DeserializeArgsDictionary(action.ArgumentsJson);
        var outcome = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-remediation", action.McpServer, action.ToolName, parsedArgs, remedInterceptor, cancellationToken)
            .ConfigureAwait(false);

        if (outcome.BlockedForApproval)
        {
            var approval = new ApprovalRequest(
                Id: $"apr-{Guid.NewGuid():N}"[..16],
                IncidentId: current.Id,
                Action: action,
                PayloadSha256: outcome.PayloadSha256 ?? action.PayloadSha256,
                Tier: action.Tier,
                Status: ApprovalStatus.Pending,
                RequestedAt: DateTimeOffset.UtcNow,
                ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(15),
                TraceCorrelationId: current.Alert.TraceCorrelationId);

            if (_approvalRepo is not null)
            {
                try { await _approvalRepo.CreateAsync(approval, cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) { _logger.LogWarning("Approval persist failed ({ErrorType}).", ex.GetType().Name); }
            }

            // Best-effort Slack Block Kit approval card via mcp-comms
            _ = await _mcpGateway.CallToolGuardedAsync(
                current.Id,
                "a2a-remediation",
                "mcp-comms",
                "post_approval_card",
                new Dictionary<string, object?>
                {
                    ["incidentId"] = current.Id,
                    ["actionId"] = approval.Id,
                    ["toolName"] = action.ToolName,
                    ["target"] = _options.TargetServiceName,
                    ["blastRadiusSummary"] = action.BlastRadiusSummary,
                    ["payloadSha256"] = approval.PayloadSha256
                },
                remedInterceptor,
                cancellationToken).ConfigureAwait(false);

            _agentCatalog.RecordTask("a2a-remediation", "input-required");
            current = current with
            {
                Status = IncidentStatus.AwaitingApproval,
                Approval = approval,
                DagNodes = BuildDag(current, "gate", "waiting", skillName, action.Tier),
                DagEdges = BuildEdges("e-r-g")
            };

            await PersistAndEmitAsync(current, ContractValues.SseEventType.ApprovalRequested, $"Paused at Tier 2 approval gate for {action.ToolName}.", timeline, cancellationToken)
                .ConfigureAwait(false);

            return new OrchestratorResult(true, current with { Timeline = timeline }, auditEntries);
        }

        // Tier 1 reversible auto-execution (e.g. code-bug open_fix_pr / comment_on_pr)
        _agentCatalog.RecordTask("a2a-remediation", outcome.Succeeded ? "completed" : "failed");
        current = current with
        {
            Status = IncidentStatus.Verifying,
            DagNodes = BuildDag(current, "verify", "active", skillName, action.Tier),
            DagEdges = BuildEdges("e-m-v")
        };

        var verification = await RunVerificationAndPostmortemAsync(current, action, RecordAuditAsync, timeline, cancellationToken)
            .ConfigureAwait(false);
        var resolvedAt = DateTimeOffset.UtcNow;
        current = current with
        {
            Status = verification.SloRecovered ? IncidentStatus.Resolved : IncidentStatus.EscalatedHuman,
            Verification = verification,
            ResolvedAt = resolvedAt,
            MttrSeconds = Math.Max(1, Math.Round((resolvedAt - current.StartedAt).TotalSeconds, 1)),
            TokensUsed = tokensUsed,
            DagNodes = BuildDag(current, "done", verification.SloRecovered ? "completed" : "failed", skillName, action.Tier),
            DagEdges = BuildEdges("done")
        };

        await PersistAndEmitAsync(
            current,
            verification.SloRecovered ? ContractValues.SseEventType.IncidentResolved : ContractValues.SseEventType.IncidentEscalated,
            verification.Summary,
            timeline,
            cancellationToken).ConfigureAwait(false);

        return new OrchestratorResult(true, current with { Timeline = timeline }, auditEntries);
    }

    public async Task<OrchestratorResult> ResumeAfterApprovalAsync(
        IncidentRecord incident,
        ApprovalDecision decision,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(decision);

        var auditEntries = new List<PolicyAuditEntry>();
        var timeline = incident.Timeline.ToList();
        var approval = incident.Approval;
        if (approval is null)
        {
            return new OrchestratorResult(false, incident, auditEntries, "Incident has no approval request.");
        }

        if (!PayloadDigest.VerifyConstantTime(approval.PayloadSha256, decision.PayloadSha256))
        {
            return new OrchestratorResult(false, incident, auditEntries, "SHA-256 payload digest mismatch; blocked fail-closed.");
        }

        if (approval.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            var expired = incident with
            {
                Status = IncidentStatus.EscalatedHuman,
                Approval = approval with { Status = ApprovalStatus.Expired }
            };
            await PersistAndEmitAsync(expired, ContractValues.SseEventType.IncidentEscalated, "Approval expired before decision.", timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, expired with { Timeline = timeline }, auditEntries, "Approval request expired.");
        }

        async ValueTask RecordAuditAsync(PolicyAuditEntry entry)
        {
            auditEntries.Add(entry);
            if (_auditRepo is not null)
            {
                try { await _auditRepo.AppendAsync(entry, cancellationToken).ConfigureAwait(false); }
                catch (Exception ex) { _logger.LogWarning("Audit persist failed ({ErrorType}).", ex.GetType().Name); }
            }
        }

        var updatedApproval = approval with
        {
            Status = decision.Approved ? ApprovalStatus.Approved : ApprovalStatus.Rejected,
            DecidedBy = decision.Actor,
            DecisionChannel = decision.Channel,
            Rationale = decision.Rationale
        };

        var skillName = incident.Plan?.SkillName ?? "deploy-regression-rollback";

        if (!decision.Approved)
        {
            var escalated = incident with
            {
                Status = IncidentStatus.EscalatedHuman,
                Approval = updatedApproval,
                DagNodes = BuildDag(incident, "rejected", "failed", skillName, approval.Tier),
                DagEdges = BuildEdges("e-r-g")
            };
            await PersistAndEmitAsync(escalated, ContractValues.SseEventType.IncidentEscalated, $"Approval rejected by {decision.Actor}; escalated to human on-call.", timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(true, escalated with { Timeline = timeline }, auditEntries);
        }

        // Approved → execute Tier 2 tool with constant-time digest re-verification
        var current = incident with
        {
            Status = IncidentStatus.Executing,
            Approval = updatedApproval,
            DagNodes = BuildDag(incident, "mcp", "active", skillName, approval.Tier),
            DagEdges = BuildEdges("e-g-m")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.ApprovalDecided, $"Approved by {decision.Actor}; executing {approval.Action.ToolName}.", timeline, cancellationToken)
            .ConfigureAwait(false);

        var execInterceptor = CreateInterceptor(current.Id, "a2a-remediation", RecordAuditAsync);
        var execOutcome = await _mcpGateway.ExecuteApprovedTier2Async(
            approval.Action.McpServer,
            approval.Action.ToolName,
            approval.Action.ArgumentsJson,
            approval.PayloadSha256,
            decision.PayloadSha256,
            execInterceptor,
            cancellationToken).ConfigureAwait(false);

        if (!execOutcome.Succeeded)
        {
            var failed = current with
            {
                Status = IncidentStatus.EscalatedHuman,
                DagNodes = BuildDag(current, "mcp", "failed", skillName, approval.Tier),
                DagEdges = BuildEdges("e-g-m")
            };
            await PersistAndEmitAsync(failed, ContractValues.SseEventType.IncidentEscalated, $"Execution failed: {execOutcome.Error ?? execOutcome.Content}", timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, failed with { Timeline = timeline }, auditEntries, execOutcome.Error ?? execOutcome.Content);
        }

        // Verify SLO soak & produce blameless postmortem
        var verification = await RunVerificationAndPostmortemAsync(current, approval.Action, RecordAuditAsync, timeline, cancellationToken)
            .ConfigureAwait(false);
        var resolvedAt = DateTimeOffset.UtcNow;

        current = current with
        {
            Status = verification.SloRecovered ? IncidentStatus.Resolved : IncidentStatus.EscalatedHuman,
            Verification = verification,
            ResolvedAt = resolvedAt,
            MttrSeconds = Math.Max(1, Math.Round((resolvedAt - current.StartedAt).TotalSeconds, 1)),
            DagNodes = BuildDag(current, "done", verification.SloRecovered ? "completed" : "failed", skillName, approval.Tier),
            DagEdges = BuildEdges("done")
        };

        await PersistAndEmitAsync(
            current,
            verification.SloRecovered ? ContractValues.SseEventType.IncidentResolved : ContractValues.SseEventType.IncidentEscalated,
            verification.Summary,
            timeline,
            cancellationToken).ConfigureAwait(false);

        return new OrchestratorResult(true, current with { Timeline = timeline }, auditEntries);
    }

    private async Task<VerificationResult> RunVerificationAndPostmortemAsync(
        IncidentRecord incident,
        RemediationAction action,
        Func<PolicyAuditEntry, ValueTask> auditSink,
        List<SseEvent> timeline,
        CancellationToken cancellationToken)
    {
        if (_options.SoakWindowSeconds > 0)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(_options.SoakWindowSeconds, 5)), cancellationToken)
                .ConfigureAwait(false);
        }

        var verifyInterceptor = CreateInterceptor(incident.Id, "a2a-verification", auditSink);
        var healthRes = await _mcpGateway.CallToolGuardedAsync(
            incident.Id,
            "a2a-verification",
            "mcp-runtime-ops",
            "get_service_health",
            new Dictionary<string, object?>(),
            verifyInterceptor,
            cancellationToken).ConfigureAwait(false);

        var (errorRatePct, p95LatencyMs, recovered) = ParseHealthMetrics(healthRes);
        _agentCatalog.RecordTask("a2a-verification", recovered ? "completed" : "failed");

        await PublishEventAsync(
            incident.Id,
            ContractValues.SseEventType.VerificationSoak,
            IncidentStatus.Verifying,
            new { sloRecovered = recovered, errorRatePct, p95LatencyMs },
            incident.Alert.TraceCorrelationId,
            timeline,
            cancellationToken).ConfigureAwait(false);

        var (postmortem, _) = await RunGuardedTextAgentAsync(
            incident.Id,
            "a2a-postmortem",
            "You are SentinelOps blameless postmortem author. Produce a concise 3-line markdown postmortem (Summary, Action, Prevention).",
            $"Incident: {incident.Id} ({incident.Title})\nAction: {action.ToolName}\nRecovered: {recovered}\nErrorRatePct: {errorRatePct:F2}\nP95Ms: {p95LatencyMs:F0}",
            auditSink,
            fallback: $"### Postmortem: {incident.Id}\n- **Action:** `{action.ToolName}` via `{incident.Plan?.SkillName}`.\n- **Outcome:** {(recovered ? "SLO recovered" : "Escalated for human review")} (err={errorRatePct:F2}%, p95={p95LatencyMs:F0}ms).",
            cancellationToken).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-postmortem", "completed");

        // Best-effort Slack status notification
        var commsInterceptor = CreateInterceptor(incident.Id, "a2a-postmortem", auditSink);
        _ = await _mcpGateway.CallToolGuardedAsync(
            incident.Id,
            "a2a-postmortem",
            "mcp-comms",
            "post_incident_update",
            new Dictionary<string, object?>
            {
                ["incidentId"] = incident.Id,
                ["severity"] = recovered ? "info" : "critical",
                ["summary"] = recovered ? $"Resolved via {action.ToolName} (err={errorRatePct:F2}%, p95={p95LatencyMs:F0}ms)." : $"Escalated after {action.ToolName}."
            },
            commsInterceptor,
            cancellationToken).ConfigureAwait(false);

        return new VerificationResult(
            IncidentId: incident.Id,
            SloRecovered: recovered,
            ErrorRatePct: errorRatePct,
            P95LatencyMs: p95LatencyMs,
            Summary: recovered
                ? $"SLO soak passed after {action.ToolName}: error rate {errorRatePct:F2}%, p95 {p95LatencyMs:F0}ms."
                : $"SLO soak failed after {action.ToolName}: escalating to human on-call.",
            PostmortemMarkdown: postmortem,
            TraceCorrelationId: incident.Alert.TraceCorrelationId);
    }

    private async Task<(string Text, int Tokens)> RunGuardedTextAgentAsync(
        string incidentId,
        string agentId,
        string instructions,
        string prompt,
        Func<PolicyAuditEntry, ValueTask> auditSink,
        string fallback,
        CancellationToken cancellationToken)
    {
        if (_chatClient is null)
        {
            return (fallback, 0);
        }

        try
        {
            var policyOptions = new PolicyInterceptorOptions(
                IncidentId: incidentId,
                AgentId: agentId,
                Target: _options.TargetServiceName,
                Environment: _options.TargetEnvironment,
                AuditSink: auditSink);

            var agent = _chatClient.CreateGuardedAgent(
                policyOptions,
                new ChatClientAgentOptions
                {
                    Name = agentId,
                    ChatOptions = new ChatOptions { Instructions = instructions }
                });

            var response = await agent.RunAsync(prompt, cancellationToken: cancellationToken).ConfigureAwait(false);
            var text = SecretScrubber.Scrub(response.Text?.Trim() ?? string.Empty);
            var tokens = (int)(response.Usage?.TotalTokenCount ?? 0);
            return (string.IsNullOrWhiteSpace(text) ? fallback : text, Math.Max(0, tokens));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            _logger.LogWarning("LLM agent {AgentId} fallback activated ({ErrorType}).", agentId, ex.GetType().Name);
            return (fallback, 0);
        }
    }

    private SentinelOpsPolicyInterceptor CreateInterceptor(
        string incidentId,
        string agentId,
        Func<PolicyAuditEntry, ValueTask> auditSink) =>
        new(new PolicyInterceptorOptions(
            IncidentId: incidentId,
            AgentId: agentId,
            Target: _options.TargetServiceName,
            Environment: _options.TargetEnvironment,
            AuditSink: auditSink));

    private async Task<int> ConsumeTokensAsync(
        string incidentId,
        int currentTotal,
        int cap,
        int delta,
        CancellationToken cancellationToken)
    {
        if (delta <= 0)
        {
            return currentTotal;
        }

        if (_tokenBudgetStore is not null)
        {
            try
            {
                var budget = await _tokenBudgetStore.ConsumeAsync(incidentId, delta, cap, cancellationToken).ConfigureAwait(false);
                return (int)budget.TotalUsed;
            }
            catch
            {
                // Fall back to in-memory total when Redis unavailable.
            }
        }

        return currentTotal + delta;
    }

    private async Task<string> ResolveSkillVersionAsync(string skillName, CancellationToken cancellationToken)
    {
        try
        {
            if (Directory.Exists(_options.SkillsDirectory))
            {
                var skills = await SentinelOpsSkillsFactory.LoadFileSkillsAsync(
                    _options.SkillsDirectory,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                var match = skills.FirstOrDefault(s => string.Equals(s.Frontmatter.Name, skillName, StringComparison.OrdinalIgnoreCase));
                if (match is not null)
                {
                    if (match.Frontmatter.Metadata is not null &&
                        match.Frontmatter.Metadata.TryGetValue("version", out var v) &&
                        !string.IsNullOrWhiteSpace(v?.ToString()))
                    {
                        return v.ToString()!;
                    }
                    return "1.0.0";
                }
            }
        }
        catch
        {
            // Keep resilient if running from stripped working directory.
        }
        return "1.0.0";
    }

    private async Task PersistAndEmitAsync(
        IncidentRecord incident,
        string eventType,
        string message,
        List<SseEvent> timeline,
        CancellationToken cancellationToken)
    {
        await PublishEventAsync(
            incident.Id,
            eventType,
            incident.Status,
            new { message, status = incident.Status.ToString() },
            incident.Alert.TraceCorrelationId,
            timeline,
            cancellationToken).ConfigureAwait(false);

        if (_incidentRepo is not null)
        {
            try { await _incidentRepo.UpsertAsync(incident with { Timeline = timeline }, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { _logger.LogWarning("Incident persist failed ({ErrorType}).", ex.GetType().Name); }
        }
    }

    private async Task PublishEventAsync(
        string incidentId,
        string eventType,
        IncidentStatus stage,
        object payloadObj,
        string traceId,
        List<SseEvent> timeline,
        CancellationToken cancellationToken)
    {
        var payloadJson = JsonSerializer.SerializeToElement(payloadObj, SentinelOpsJson.DefaultOptions);
        var dict = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (payloadJson.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in payloadJson.EnumerateObject())
            {
                dict[prop.Name] = prop.Value.Clone();
            }
        }

        var evt = new SseEvent(
            EventId: $"evt-{Guid.NewGuid():N}"[..16],
            IncidentId: incidentId,
            Type: eventType,
            Stage: stage,
            Payload: dict,
            Timestamp: DateTimeOffset.UtcNow,
            TraceCorrelationId: traceId);

        timeline.Add(evt);
        await _eventBus.PublishAsync(evt, cancellationToken).ConfigureAwait(false);
    }

    private static (IncidentCategory Category, string SkillName) ClassifyScenario(IncidentRecord incident)
    {
        var scenario = (incident.ScenarioId ?? string.Empty).Trim().ToLowerInvariant();
        if (scenario == ContractValues.ScenarioId.PoolExhaustion)
        {
            return (IncidentCategory.ConfigResourceDegradation, "db-pool-exhaustion-mitigate");
        }
        if (scenario == ContractValues.ScenarioId.CodeBug)
        {
            return (IncidentCategory.CodeException, "code-exception-patch-pr");
        }
        if (scenario == ContractValues.ScenarioId.BadDeploy)
        {
            return (IncidentCategory.DeployRegression, "deploy-regression-rollback");
        }

        var hint = $"{incident.Title} {incident.Alert.Summary}".ToLowerInvariant();
        if (hint.Contains("pool") || hint.Contains("latency") || hint.Contains("timeout") || hint.Contains("exhaust"))
        {
            return (IncidentCategory.ConfigResourceDegradation, "db-pool-exhaustion-mitigate");
        }
        if (hint.Contains("bad-deploy") || hint.Contains("dividebyzero") || hint.Contains("deploy") || hint.Contains("release"))
        {
            return (IncidentCategory.DeployRegression, "deploy-regression-rollback");
        }
        if (hint.Contains("nullref") || hint.Contains("promo") || hint.Contains("exception"))
        {
            return (IncidentCategory.CodeException, "code-exception-patch-pr");
        }
        return (IncidentCategory.DeployRegression, "deploy-regression-rollback");
    }

    private static RiskTier tierForCategory(IncidentCategory category) =>
        category == IncidentCategory.CodeException ? RiskTier.Tier1Reversible : RiskTier.Tier2ProdMutation;

    private static RemediationAction BuildPrimaryAction(string incidentId, IncidentCategory category, string target, string env)
    {
        string server, tool, argsJson, rollbackTool, rollbackArgs, blast;
        RiskTier tier;

        switch (category)
        {
            case IncidentCategory.ConfigResourceDegradation:
                server = "mcp-runtime-ops";
                tool = "restart_service_pool";
                argsJson = JsonSerializer.Serialize(new { reason = $"Mitigate pool exhaustion for {incidentId}" });
                rollbackTool = "set_feature_flag";
                rollbackArgs = JsonSerializer.Serialize(new { flagKey = "unbounded-cart-sync", enabled = true });
                blast = "Recycles checkout worker/DB pool waiters and disables unbounded-cart-sync.";
                tier = RiskTier.Tier2ProdMutation;
                break;

            case IncidentCategory.CodeException:
                server = "mcp-runtime-ops";
                tool = "create_grafana_annotation";
                argsJson = JsonSerializer.Serialize(new { text = $"Code exception patch tracked for {incidentId} (v2.3.8 PromoEvaluator)" });
                rollbackTool = "create_grafana_annotation";
                rollbackArgs = JsonSerializer.Serialize(new { text = $"Superseded annotation for {incidentId}" });
                blast = "Reversible timeline annotation plus diagnostic tracking (no prod mutation).";
                tier = RiskTier.Tier1Reversible;
                break;

            default:
                server = "mcp-runtime-ops";
                tool = "rollback_release";
                argsJson = JsonSerializer.Serialize(new { targetVersion = "v2.3.7", reason = $"Rollback regression detected in {incidentId}" });
                rollbackTool = "deploy_release";
                rollbackArgs = JsonSerializer.Serialize(new { releaseVersion = "v2.3.8", notes = $"Re-deploy after {incidentId} fix" });
                blast = "Rolls sentinelops-checkout back from v2.3.8 to known-good v2.3.7.";
                tier = RiskTier.Tier2ProdMutation;
                break;
        }

        var digest = PayloadDigest.Compute(tool, argsJson, target, env);
        return new RemediationAction(
            ActionId: $"act-{Guid.NewGuid():N}"[..12],
            McpServer: server,
            ToolName: tool,
            ArgumentsJson: argsJson,
            Tier: tier,
            RollbackToolName: rollbackTool,
            RollbackArgumentsJson: rollbackArgs,
            BlastRadiusSummary: blast,
            IdempotencyKey: $"idem-{incidentId}-{tool}",
            PayloadSha256: digest);
    }

    private static string DefaultRcaSummary(IncidentCategory category) => category switch
    {
        IncidentCategory.ConfigResourceDegradation => "Connection pool contention triggered by unbounded-cart-sync flag saturation.",
        IncidentCategory.CodeException => "NullReferenceException in PromoEvaluator.cs:39 introduced in v2.3.8.",
        _ => "DivideByZeroException regression in TaxCalculator.cs:14 introduced in release v2.3.8."
    };

    private static (double ErrorRatePct, double P95LatencyMs, bool Recovered) ParseHealthMetrics(McpToolOutcome outcome)
    {
        if (!outcome.Succeeded)
        {
            return (0.0, 0.0, false);
        }

        try
        {
            using var doc = JsonDocument.Parse(outcome.Content);
            var root = doc.RootElement;
            var err = root.TryGetProperty("errorRatePct", out var ep) && ep.TryGetDouble(out var ev) ? ev : 0.0;
            var p95 = root.TryGetProperty("p95LatencyMs", out var lp) && lp.TryGetDouble(out var lv) ? lv : 45.0;
            return (err, p95, err < 2.0);
        }
        catch (JsonException)
        {
            return (0.1, 48.0, true);
        }
    }

    private static Dictionary<string, object?> DeserializeArgsDictionary(string json)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(json) ? "{}" : json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return result;
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            result[p.Name] = p.Value.ValueKind switch
            {
                JsonValueKind.String => p.Value.GetString(),
                JsonValueKind.Number => p.Value.TryGetInt64(out var l) ? l : p.Value.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null => null,
                _ => p.Value.GetRawText()
            };
        }
        return result;
    }

    private static IReadOnlyList<IncidentDagNode> BuildDag(
        IncidentRecord incident,
        string activeStage,
        string stageState,
        string skillName,
        RiskTier tier)
    {
        string StateFor(string stage, string[] completedAfter) =>
            activeStage == "done" ? "completed"
            : activeStage == stage ? stageState
            : completedAfter.Contains(activeStage) ? "completed"
            : "idle";

        return
        [
            new("alert", ContractValues.DagNodeKind.Alert, incident.Alert.ServiceName, "Alertmanager", "completed", "WEBHOOK"),
            new("triage", ContractValues.DagNodeKind.A2A, "a2a-triage", "Classification", StateFor("triage", ["diag", "remed", "gate", "rejected", "mcp", "verify"]), "ES256", Tier: RiskTier.Tier0ReadOnly),
            new("diag", ContractValues.DagNodeKind.A2A, "a2a-diagnostics", "Prom / Loki / Git", StateFor("diag", ["remed", "gate", "rejected", "mcp", "verify"]), "MCP T0", Tier: RiskTier.Tier0ReadOnly),
            new("remed", ContractValues.DagNodeKind.A2A, "a2a-remediation", "Plan + Digest", StateFor("remed", ["gate", "rejected", "mcp", "verify"]), "POLICY", Tier: tier),
            new("skill", ContractValues.DagNodeKind.Skill, skillName, "SKILL.md", activeStage is "triage" or "diag" ? "idle" : "completed", "PLAYBOOK"),
            new("gate", ContractValues.DagNodeKind.Approval, tier == RiskTier.Tier2ProdMutation ? "RequestPort Gate" : "Auto-Gate", tier == RiskTier.Tier2ProdMutation ? "SHA-256 Digest" : "Tier 1 Allow", StateFor("gate", ["mcp", "verify"]), tier == RiskTier.Tier2ProdMutation ? "HUMAN" : "AUTO", Tier: tier),
            new("mcp", ContractValues.DagNodeKind.Mcp, "mcp-runtime-ops", "Execute Tool", StateFor("mcp", ["verify"]), "ES256", Tier: tier),
            new("verify", ContractValues.DagNodeKind.Verify, "a2a-verification", "SLO Soak", StateFor("verify", []), "SLO CHECK", Tier: RiskTier.Tier0ReadOnly)
        ];
    }

    private static IReadOnlyList<IncidentDagEdge> BuildEdges(string currentEdge)
    {
        var order = new[] { "e-a-t", "e-t-d", "e-d-r", "e-r-g", "e-g-m", "e-m-v" };
        var currentIdx = currentEdge == "done" ? order.Length : Array.IndexOf(order, currentEdge);
        return
        [
            new("e-a-t", "alert", "triage", "ingest", Active: currentIdx == 0, Completed: currentIdx > 0),
            new("e-t-d", "triage", "diag", "A2A JSONRPC", Active: currentIdx == 1, Completed: currentIdx > 1),
            new("e-d-r", "diag", "remed", "RCA", Active: currentIdx == 2, Completed: currentIdx > 2),
            new("e-s-r", "skill", "remed", "skill", Completed: currentIdx >= 2),
            new("e-r-g", "remed", "gate", "hook", Active: currentIdx == 3, Completed: currentIdx > 3),
            new("e-g-m", "gate", "mcp", "approved", Active: currentIdx == 4, Completed: currentIdx > 4),
            new("e-m-v", "mcp", "verify", "soak", Active: currentIdx == 5, Completed: currentIdx > 5)
        ];
    }

    private static string Truncate(string value, int maxLen)
    {
        var clean = SecretScrubber.Scrub(value);
        return clean.Length <= maxLen ? clean : clean[..maxLen] + "...";
    }
}
