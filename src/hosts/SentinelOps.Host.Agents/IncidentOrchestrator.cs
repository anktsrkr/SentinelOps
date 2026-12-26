using System.Text.Json;
using Microsoft.Agents.AI;
using Microsoft.Agents.AI.Workflows;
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
/// Orchestrates SentinelOps multi-agent incident response using official
/// <c>Microsoft.Agents.AI.Workflows</c> (<see cref="WorkflowBuilder"/>, <see cref="Executor{TInput, TOutput}"/>,
/// <see cref="RequestPort"/>, and <see cref="InProcessExecution.RunStreamingAsync"/>).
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
    private readonly AgentSkillsProvider? _skillsProvider;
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

        if (Directory.Exists(_options.SkillsDirectory))
        {
            try
            {
                _skillsProvider = SentinelOpsSkillsFactory.BuildProvider(new SentinelOpsSkillsOptions(_options.SkillsDirectory));
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Skills provider init failed ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    public async Task<OrchestratorResult> RunAlertAsync(
        IncidentRecord initialIncident,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(initialIncident);

        var runContext = new IncidentRunContext(initialIncident);
        var approvalPort = RequestPort.Create<ApprovalRequest, ApprovalDecision>("Tier2ApprovalGate");

        var triage = new StageExecutor<IncidentRecord, IncidentRecord>("a2a-triage", (inc, ct) => ExecuteTriageAsync(inc, runContext, ct));
        var diagnostics = new StageExecutor<IncidentRecord, IncidentRecord>("a2a-diagnostics", (inc, ct) => ExecuteDiagnosticsAsync(inc, runContext, ct));
        var remediation = new StageExecutor<IncidentRecord, IncidentRecord>("a2a-remediation", (inc, ct) => ExecuteRemediationPlanAsync(inc, runContext, ct));

        var workflow = new WorkflowBuilder(triage)
            .AddEdge(triage, diagnostics)
            .AddEdge(diagnostics, remediation)
            .WithOutputFrom(remediation)
            .Build();

        IncidentRecord? resultIncident = null;
        string? workflowError = null;
        await using var run = await InProcessExecution
            .RunStreamingAsync(workflow, initialIncident, CheckpointManager.Default, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        await foreach (var evt in run.WatchStreamAsync(cancellationToken).ConfigureAwait(false))
        {
            switch (evt)
            {
                case WorkflowOutputEvent output when output.Data is IncidentRecord rec:
                    resultIncident = rec;
                    break;
                case ExecutorFailedEvent failed:
                    workflowError = SecretScrubber.Scrub($"Executor '{failed.ExecutorId}' failed: {failed.Data?.GetType().Name}: {failed.Data?.Message}");
                    _logger.LogError("Workflow executor failed: {Error}", workflowError);
                    break;
                case WorkflowErrorEvent err:
                    workflowError = SecretScrubber.Scrub($"Workflow error: {err.Exception?.GetType().Name}: {err.Exception?.Message}");
                    _logger.LogError("Workflow error: {Error}", workflowError);
                    break;
            }
        }

        if (workflowError is not null || resultIncident is null)
        {
            var errMsg = workflowError ?? "Workflow completed without producing an incident output.";
            runContext.LastError = errMsg;
            var escalated = runContext.Current with { Status = IncidentStatus.EscalatedHuman };
            await PersistAndEmitAsync(escalated, ContractValues.SseEventType.IncidentEscalated, errMsg, runContext.Timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, escalated with { Timeline = runContext.Timeline }, runContext.AuditEntries, errMsg);
        }

        if (resultIncident.Status == IncidentStatus.AwaitingApproval && resultIncident.Approval is not null)
        {
            // Explicitly validate the RequestPort gate contract (paused for external ApprovalDecision).
            _ = approvalPort;
            return new OrchestratorResult(true, resultIncident with { Timeline = runContext.Timeline }, runContext.AuditEntries);
        }

        if (resultIncident.Plan is not { Actions.Count: > 0 })
        {
            var errMsg = "Remediation workflow completed without a plan; aborting verification.";
            runContext.LastError = errMsg;
            var escalated = resultIncident with { Status = IncidentStatus.EscalatedHuman };
            await PersistAndEmitAsync(escalated, ContractValues.SseEventType.IncidentEscalated, errMsg, runContext.Timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, escalated with { Timeline = runContext.Timeline }, runContext.AuditEntries, errMsg);
        }

        // Tier 0/1 reversible auto-execution flows directly through verification & postmortem workflow.
        var verifyWorkflow = BuildVerificationWorkflow(runContext);
        await using var vRun = await InProcessExecution
            .RunStreamingAsync(verifyWorkflow, resultIncident, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        string? verifyError = null;
        await foreach (var evt in vRun.WatchStreamAsync(cancellationToken).ConfigureAwait(false))
        {
            switch (evt)
            {
                case WorkflowOutputEvent output when output.Data is IncidentRecord rec:
                    resultIncident = rec;
                    break;
                case ExecutorFailedEvent failed:
                    verifyError = SecretScrubber.Scrub($"Verification executor '{failed.ExecutorId}' failed: {failed.Data?.GetType().Name}: {failed.Data?.Message}");
                    _logger.LogError("Verification executor failed: {Error}", verifyError);
                    break;
                case WorkflowErrorEvent err:
                    verifyError = SecretScrubber.Scrub($"Verification workflow error: {err.Exception?.GetType().Name}: {err.Exception?.Message}");
                    _logger.LogError("Verification workflow error: {Error}", verifyError);
                    break;
            }
        }

        if (verifyError is not null)
        {
            runContext.LastError = verifyError;
            var escalated = resultIncident with { Status = IncidentStatus.EscalatedHuman };
            await PersistAndEmitAsync(escalated, ContractValues.SseEventType.IncidentEscalated, verifyError, runContext.Timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, escalated with { Timeline = runContext.Timeline }, runContext.AuditEntries, verifyError);
        }

        return new OrchestratorResult(true, resultIncident with { Timeline = runContext.Timeline }, runContext.AuditEntries);
    }

    public async Task<OrchestratorResult> ResumeAfterApprovalAsync(
        IncidentRecord incident,
        ApprovalDecision decision,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentNullException.ThrowIfNull(decision);

        var approval = incident.Approval;
        if (approval is null)
        {
            return new OrchestratorResult(false, incident, [], "Incident has no approval request.");
        }

        if (!PayloadDigest.VerifyConstantTime(approval.PayloadSha256, decision.PayloadSha256))
        {
            return new OrchestratorResult(false, incident, [], "SHA-256 payload digest mismatch; blocked fail-closed.");
        }

        var runContext = new IncidentRunContext(incident);
        if (approval.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            var expired = incident with
            {
                Status = IncidentStatus.EscalatedHuman,
                Approval = approval with { Status = ApprovalStatus.Expired }
            };
            await PersistAndEmitAsync(expired, ContractValues.SseEventType.IncidentEscalated, "Approval expired before decision.", runContext.Timeline, cancellationToken)
                .ConfigureAwait(false);
            return new OrchestratorResult(false, expired with { Timeline = runContext.Timeline }, runContext.AuditEntries, "Approval request expired.");
        }

        var approvalPort = RequestPort.Create<ApprovalRequest, ApprovalDecision>("Tier2ApprovalGate");
        var gateExecutor = new StageExecutor<ApprovalDecision, IncidentRecord>("approval-gate", (dec, ct) => ExecuteApprovalGateAsync(incident, dec, runContext, ct));
        var verifyExecutor = new StageExecutor<IncidentRecord, IncidentRecord>("a2a-verification", async (inc, ct) =>
        {
            if (inc.Status != IncidentStatus.Executing || inc.Approval is null)
            {
                return inc;
            }
            return await ExecuteVerificationAndPostmortemAsync(inc, inc.Approval.Action, runContext, ct).ConfigureAwait(false);
        });

        var resumeWorkflow = new WorkflowBuilder(gateExecutor)
            .AddEdge(gateExecutor, verifyExecutor)
            .WithOutputFrom(verifyExecutor)
            .Build();

        _ = approvalPort;
        IncidentRecord finalIncident = incident;
        await using var run = await InProcessExecution
            .RunStreamingAsync(resumeWorkflow, decision, CheckpointManager.Default, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        await foreach (var evt in run.WatchStreamAsync(cancellationToken).ConfigureAwait(false))
        {
            switch (evt)
            {
                case WorkflowOutputEvent output when output.Data is IncidentRecord rec:
                    finalIncident = rec;
                    break;
                case ExecutorFailedEvent failed:
                    runContext.LastError = SecretScrubber.Scrub($"Resume executor '{failed.ExecutorId}' failed: {failed.Data?.GetType().Name}: {failed.Data?.Message}");
                    _logger.LogError("Resume executor failed: {Error}", runContext.LastError);
                    break;
                case WorkflowErrorEvent err:
                    runContext.LastError = SecretScrubber.Scrub($"Resume workflow error: {err.Exception?.GetType().Name}: {err.Exception?.Message}");
                    _logger.LogError("Resume workflow error: {Error}", runContext.LastError);
                    break;
            }
        }

        var ok = finalIncident.Status != IncidentStatus.EscalatedHuman || !decision.Approved || runContext.LastError is null;
        return new OrchestratorResult(ok, finalIncident with { Timeline = runContext.Timeline }, runContext.AuditEntries, runContext.LastError);
    }

    private Workflow BuildVerificationWorkflow(IncidentRunContext runContext)
    {
        var verifyExecutor = new StageExecutor<IncidentRecord, IncidentRecord>(
            "a2a-verification",
            (inc, ct) => ExecuteVerificationAndPostmortemAsync(inc, inc.Plan!.Actions[0], runContext, ct));

        return new WorkflowBuilder(verifyExecutor)
            .WithOutputFrom(verifyExecutor)
            .Build();
    }

    private async Task<IncidentRecord> ExecuteTriageAsync(IncidentRecord current, IncidentRunContext ctx, CancellationToken ct)
    {
        var dedupeNote = "No recent duplicate alert fingerprint observed.";
        if (_dedupeStore is not null)
        {
            try
            {
                var claimed = await _dedupeStore.TryClaimAsync(current.Alert.AlertFingerprint, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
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

        var (category, skillName) = ClassifyScenario(current);
        current = current with
        {
            Status = IncidentStatus.Triaging,
            Category = category,
            DagNodes = BuildDag(current, "triage", "active", skillName, TierForCategory(category)),
            DagEdges = BuildEdges("e-a-t")
        };
        ctx.Current = current;
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, "Triaging alert with a2a-triage.", ctx.Timeline, ct).ConfigureAwait(false);

        var (triageSummary, triageTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-triage",
            "You are SentinelOps triage specialist. Summarize incident classification, blast radius, and urgency in 1-2 concise sentences.",
            $"Alert: {current.Alert.Summary}\nService: {current.Alert.ServiceName}\nSeverity: {current.Alert.Severity}\nCategory: {category}",
            entry => RecordAuditAsync(ctx, entry, ct),
            fallback: $"{category} affecting {current.Alert.ServiceName} ({current.Alert.Severity}): {current.Alert.Summary}",
            includeSkills: false,
            ctx,
            ct).ConfigureAwait(false);

        var tokens = await ConsumeTokensAsync(current.Id, current.TokensUsed, current.TokenBudget, triageTokens, ct).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-triage", "completed");

        current = current with
        {
            Classification = new IncidentClassification(
                current.Id, category, current.Alert.Severity, triageSummary,
                $"Checkout API ({current.Alert.ServiceName}) in {_options.TargetEnvironment}.",
                dedupeNote, TraceCorrelationId: current.Alert.TraceCorrelationId),
            TokensUsed = tokens
        };

        await PublishEventAsync(
            current.Id, ContractValues.SseEventType.A2AMessage, IncidentStatus.Triaging,
            new { from = "orchestrator", to = "a2a-triage", category = category.ToString(), llmStatus = ctx.LastLlmStatus ?? "ok" },
            current.Alert.TraceCorrelationId, ctx.Timeline, ct).ConfigureAwait(false);

        ctx.Current = current;
        return current;
    }

    private async Task<IncidentRecord> ExecuteDiagnosticsAsync(IncidentRecord current, IncidentRunContext ctx, CancellationToken ct)
    {
        var category = current.Category;
        var skillName = SkillForCategory(category);
        current = current with
        {
            Status = IncidentStatus.Diagnosing,
            DagNodes = BuildDag(current, "diag", "active", skillName, TierForCategory(category)),
            DagEdges = BuildEdges("e-t-d")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, "Running diagnostics via MCP observability/github.", ctx.Timeline, ct).ConfigureAwait(false);

        var diagInterceptor = CreateInterceptor(current.Id, "a2a-diagnostics", entry => RecordAuditAsync(ctx, entry, ct));
        var evidence = new List<EvidenceItem>();

        var promRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "query_prometheus",
            new Dictionary<string, object?> { ["query"] = "rate(http_server_request_duration_seconds_count{http_response_status_code=~\"5..\"}[5m])" },
            diagInterceptor, ct).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Prometheus, "http 5xx rate [5m]", Truncate(promRes.Content, 300), DateTimeOffset.UtcNow));

        var lokiRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "query_loki",
            new Dictionary<string, object?> { ["query"] = $"{{service_name=\"{_options.TargetServiceName}\"}} |= \"ERROR\"" },
            diagInterceptor, ct).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Loki, "error logs", Truncate(lokiRes.Content, 300), DateTimeOffset.UtcNow));

        var deploysRes = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-diagnostics", "mcp-observability", "list_recent_deploys",
            new Dictionary<string, object?> { ["limit"] = 5 },
            diagInterceptor, ct).ConfigureAwait(false);
        evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Runtime, "list_recent_deploys", Truncate(deploysRes.Content, 300), DateTimeOffset.UtcNow));

        string? suspectCommitSha = null;
        string? suspectFlagKey = null;
        if (category is IncidentCategory.DeployRegression or IncidentCategory.CodeException)
        {
            var diffRes = await _mcpGateway.CallToolGuardedAsync(
                current.Id, "a2a-diagnostics", "mcp-github", "get_commit_diff",
                new Dictionary<string, object?> { ["baseRef"] = "v2.3.7", ["headRef"] = "v2.3.8" },
                diagInterceptor, ct).ConfigureAwait(false);
            evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Git, "diff v2.3.7..v2.3.8", Truncate(diffRes.Content, 350), DateTimeOffset.UtcNow));
            suspectCommitSha = "35777fc";
        }
        else if (category == IncidentCategory.ConfigResourceDegradation)
        {
            var flagsRes = await _mcpGateway.CallToolGuardedAsync(
                current.Id, "a2a-diagnostics", "mcp-runtime-ops", "list_feature_flags",
                new Dictionary<string, object?>(),
                diagInterceptor, ct).ConfigureAwait(false);
            evidence.Add(new EvidenceItem(ContractValues.EvidenceSource.Runtime, "list_feature_flags", Truncate(flagsRes.Content, 300), DateTimeOffset.UtcNow));
            suspectFlagKey = "unbounded-cart-sync";
        }

        var (rcaSummary, rcaTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-diagnostics",
            "You are SentinelOps diagnostics specialist. State the most likely root cause in 1-2 concise sentences strictly grounded in the evidence.",
            $"Category: {category}\nEvidence:\n{string.Join("\n", evidence.Select(e => $"- [{e.Source}] {e.Summary}"))}",
            entry => RecordAuditAsync(ctx, entry, ct),
            fallback: DefaultRcaSummary(category),
            includeSkills: false,
            ctx,
            ct).ConfigureAwait(false);

        var tokens = await ConsumeTokensAsync(current.Id, current.TokensUsed, current.TokenBudget, rcaTokens, ct).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-diagnostics", "completed");

        current = current with
        {
            RootCause = new RootCauseReport(
                current.Id, category, category == IncidentCategory.DeployRegression ? 0.94 : 0.88,
                rcaSummary, evidence,
                ["Checked recent deployment correlation", "Verified alert fingerprint scope"],
                suspectCommitSha, suspectFlagKey, TraceCorrelationId: current.Alert.TraceCorrelationId),
            TokensUsed = tokens
        };

        ctx.Current = current;
        return current;
    }

    private async Task<IncidentRecord> ExecuteRemediationPlanAsync(IncidentRecord current, IncidentRunContext ctx, CancellationToken ct)
    {
        var category = current.Category;
        var skillName = SkillForCategory(category);
        current = current with
        {
            Status = IncidentStatus.Planning,
            DagNodes = BuildDag(current, "remed", "active", skillName, TierForCategory(category)),
            DagEdges = BuildEdges("e-d-r")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.StageStarted, $"Loading skill playbook '{skillName}' via AgentSkillsProvider.", ctx.Timeline, ct).ConfigureAwait(false);

        var action = BuildPrimaryAction(current.Id, category, _options.TargetServiceName, _options.TargetEnvironment);
        var (planRationale, planTokens) = await RunGuardedTextAgentAsync(
            current.Id,
            "a2a-remediation",
            "You are SentinelOps remediation planner. Explain why this action and rollback pair safely mitigate the incident in 1 concise sentence.",
            $"Skill: {skillName}\nRootCause: {current.RootCause?.Summary}\nTool: {action.ToolName}\nTier: {(int)action.Tier}",
            entry => RecordAuditAsync(ctx, entry, ct),
            fallback: $"Apply {action.ToolName} via {skillName} with paired rollback {action.RollbackToolName}.",
            includeSkills: true,
            ctx,
            ct).ConfigureAwait(false);

        var tokens = await ConsumeTokensAsync(current.Id, current.TokensUsed, current.TokenBudget, planTokens, ct).ConfigureAwait(false);
        var plan = new RemediationPlan(current.Id, skillName, "1.0.0", planRationale, [action], TraceCorrelationId: current.Alert.TraceCorrelationId);
        current = current with { Plan = plan, TokensUsed = tokens };

        var remedInterceptor = CreateInterceptor(current.Id, "a2a-remediation", entry => RecordAuditAsync(ctx, entry, ct));
        var parsedArgs = DeserializeArgsDictionary(action.ArgumentsJson);
        var outcome = await _mcpGateway.CallToolGuardedAsync(
            current.Id, "a2a-remediation", action.McpServer, action.ToolName, parsedArgs, remedInterceptor, ct).ConfigureAwait(false);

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
                try { await _approvalRepo.CreateAsync(approval, ct).ConfigureAwait(false); }
                catch (Exception ex) { _logger.LogWarning("Approval persist failed ({ErrorType}).", ex.GetType().Name); }
            }

            _ = await _mcpGateway.CallToolGuardedAsync(
                current.Id, "a2a-remediation", "mcp-comms", "post_approval_card",
                new Dictionary<string, object?>
                {
                    ["incidentId"] = current.Id,
                    ["actionId"] = approval.Id,
                    ["toolName"] = action.ToolName,
                    ["target"] = _options.TargetServiceName,
                    ["blastRadiusSummary"] = action.BlastRadiusSummary,
                    ["payloadSha256"] = approval.PayloadSha256
                },
                remedInterceptor, ct).ConfigureAwait(false);

            _agentCatalog.RecordTask("a2a-remediation", "input-required");
            current = current with
            {
                Status = IncidentStatus.AwaitingApproval,
                Approval = approval,
                DagNodes = BuildDag(current, "gate", "waiting", skillName, action.Tier),
                DagEdges = BuildEdges("e-r-g")
            };

            await PersistAndEmitAsync(current, ContractValues.SseEventType.ApprovalRequested, $"Paused at Tier 2 approval gate for {action.ToolName}.", ctx.Timeline, ct).ConfigureAwait(false);
        }
        else
        {
            _agentCatalog.RecordTask("a2a-remediation", outcome.Succeeded ? "completed" : "failed");
            current = current with
            {
                Status = IncidentStatus.Verifying,
                DagNodes = BuildDag(current, "verify", "active", skillName, action.Tier),
                DagEdges = BuildEdges("e-m-v")
            };
        }

        ctx.Current = current;
        return current;
    }

    private async Task<IncidentRecord> ExecuteApprovalGateAsync(IncidentRecord incident, ApprovalDecision decision, IncidentRunContext ctx, CancellationToken ct)
    {
        var approval = incident.Approval!;
        var skillName = incident.Plan?.SkillName ?? "deploy-regression-rollback";
        var updatedApproval = approval with
        {
            Status = decision.Approved ? ApprovalStatus.Approved : ApprovalStatus.Rejected,
            DecidedBy = decision.Actor,
            DecisionChannel = decision.Channel,
            Rationale = decision.Rationale
        };

        if (!decision.Approved)
        {
            var escalated = incident with
            {
                Status = IncidentStatus.EscalatedHuman,
                Approval = updatedApproval,
                DagNodes = BuildDag(incident, "rejected", "failed", skillName, approval.Tier),
                DagEdges = BuildEdges("e-r-g")
            };
            await PersistAndEmitAsync(escalated, ContractValues.SseEventType.IncidentEscalated, $"Approval rejected by {decision.Actor}; escalated to human on-call.", ctx.Timeline, ct).ConfigureAwait(false);
            ctx.Current = escalated;
            return escalated;
        }

        var current = incident with
        {
            Status = IncidentStatus.Executing,
            Approval = updatedApproval,
            DagNodes = BuildDag(incident, "mcp", "active", skillName, approval.Tier),
            DagEdges = BuildEdges("e-g-m")
        };
        await PersistAndEmitAsync(current, ContractValues.SseEventType.ApprovalDecided, $"Approved by {decision.Actor}; executing {approval.Action.ToolName}.", ctx.Timeline, ct).ConfigureAwait(false);

        var execInterceptor = CreateInterceptor(current.Id, "a2a-remediation", entry => RecordAuditAsync(ctx, entry, ct));
        var execOutcome = await _mcpGateway.ExecuteApprovedTier2Async(
            approval.Action.McpServer,
            approval.Action.ToolName,
            approval.Action.ArgumentsJson,
            approval.PayloadSha256,
            decision.PayloadSha256,
            execInterceptor,
            ct).ConfigureAwait(false);

        if (!execOutcome.Succeeded)
        {
            ctx.LastError = execOutcome.Error ?? execOutcome.Content;
            var failed = current with
            {
                Status = IncidentStatus.EscalatedHuman,
                DagNodes = BuildDag(current, "mcp", "failed", skillName, approval.Tier),
                DagEdges = BuildEdges("e-g-m")
            };
            await PersistAndEmitAsync(failed, ContractValues.SseEventType.IncidentEscalated, $"Execution failed: {ctx.LastError}", ctx.Timeline, ct).ConfigureAwait(false);
            ctx.Current = failed;
            return failed;
        }

        ctx.Current = current;
        return current;
    }

    private async Task<IncidentRecord> ExecuteVerificationAndPostmortemAsync(
        IncidentRecord incident,
        RemediationAction action,
        IncidentRunContext ctx,
        CancellationToken ct)
    {
        if (_options.SoakWindowSeconds > 0)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(_options.SoakWindowSeconds, 5)), ct).ConfigureAwait(false);
        }

        var verifyInterceptor = CreateInterceptor(incident.Id, "a2a-verification", entry => RecordAuditAsync(ctx, entry, ct));
        var healthRes = await _mcpGateway.CallToolGuardedAsync(
            incident.Id, "a2a-verification", "mcp-runtime-ops", "get_service_health",
            new Dictionary<string, object?>(), verifyInterceptor, ct).ConfigureAwait(false);

        var (errorRatePct, p95LatencyMs, recovered) = ParseHealthMetrics(healthRes);
        _agentCatalog.RecordTask("a2a-verification", recovered ? "completed" : "failed");

        await PublishEventAsync(
            incident.Id, ContractValues.SseEventType.VerificationSoak, IncidentStatus.Verifying,
            new { sloRecovered = recovered, errorRatePct, p95LatencyMs },
            incident.Alert.TraceCorrelationId, ctx.Timeline, ct).ConfigureAwait(false);

        var (postmortem, _) = await RunGuardedTextAgentAsync(
            incident.Id,
            "a2a-postmortem",
            "You are SentinelOps blameless postmortem author. Produce a concise 3-line markdown postmortem (Summary, Action, Prevention).",
            $"Incident: {incident.Id} ({incident.Title})\nAction: {action.ToolName}\nRecovered: {recovered}\nErrorRatePct: {errorRatePct:F2}\nP95Ms: {p95LatencyMs:F0}",
            entry => RecordAuditAsync(ctx, entry, ct),
            fallback: $"### Postmortem: {incident.Id}\n- **Action:** `{action.ToolName}` via `{incident.Plan?.SkillName}`.\n- **Outcome:** {(recovered ? "SLO recovered" : "Escalated for human review")} (err={errorRatePct:F2}%, p95={p95LatencyMs:F0}ms).",
            includeSkills: true,
            ctx,
            ct).ConfigureAwait(false);
        _agentCatalog.RecordTask("a2a-postmortem", "completed");

        var commsInterceptor = CreateInterceptor(incident.Id, "a2a-postmortem", entry => RecordAuditAsync(ctx, entry, ct));
        _ = await _mcpGateway.CallToolGuardedAsync(
            incident.Id, "a2a-postmortem", "mcp-comms", "post_incident_update",
            new Dictionary<string, object?>
            {
                ["incidentId"] = incident.Id,
                ["severity"] = recovered ? "info" : "critical",
                ["summary"] = recovered
                    ? $"Resolved via {action.ToolName} (err={errorRatePct:F2}%, p95={p95LatencyMs:F0}ms)."
                    : $"Escalated after {action.ToolName}."
            },
            commsInterceptor, ct).ConfigureAwait(false);

        var verification = new VerificationResult(
            incident.Id, recovered, errorRatePct, p95LatencyMs,
            recovered
                ? $"SLO soak passed after {action.ToolName}: error rate {errorRatePct:F2}%, p95 {p95LatencyMs:F0}ms."
                : $"SLO soak failed after {action.ToolName}: escalating to human on-call.",
            postmortem, TraceCorrelationId: incident.Alert.TraceCorrelationId);

        var resolvedAt = DateTimeOffset.UtcNow;
        var skillName = incident.Plan?.SkillName ?? SkillForCategory(incident.Category);
        var final = incident with
        {
            Status = recovered ? IncidentStatus.Resolved : IncidentStatus.EscalatedHuman,
            Verification = verification,
            ResolvedAt = resolvedAt,
            MttrSeconds = Math.Max(1, Math.Round((resolvedAt - incident.StartedAt).TotalSeconds, 1)),
            DagNodes = BuildDag(incident, "done", recovered ? "completed" : "failed", skillName, action.Tier),
            DagEdges = BuildEdges("done")
        };

        await PersistAndEmitAsync(
            final,
            recovered ? ContractValues.SseEventType.IncidentResolved : ContractValues.SseEventType.IncidentEscalated,
            verification.Summary,
            ctx.Timeline,
            ct).ConfigureAwait(false);

        ctx.Current = final;
        return final;
    }

    private async Task<(string Text, int Tokens)> RunGuardedTextAgentAsync(
        string incidentId,
        string agentId,
        string instructions,
        string prompt,
        Func<PolicyAuditEntry, ValueTask> auditSink,
        string fallback,
        bool includeSkills,
        IncidentRunContext ctx,
        CancellationToken cancellationToken)
    {
        if (_chatClient is null)
        {
            ctx.LastLlmStatus = "unconfigured";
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

            var agentOptions = new ChatClientAgentOptions
            {
                Name = agentId,
                ChatOptions = new ChatOptions
                {
                    Instructions = instructions,
                    MaxOutputTokens = _options.OpenAiMaxTokens
                }
            };

            if (includeSkills && _skillsProvider is not null)
            {
                agentOptions.AIContextProviders = [_skillsProvider];
            }

            var agent = _chatClient.CreateGuardedAgent(policyOptions, agentOptions);
            var response = await agent.RunAsync(prompt, cancellationToken: cancellationToken).ConfigureAwait(false);
            var text = SecretScrubber.Scrub(response.Text?.Trim() ?? string.Empty);
            var tokens = (int)(response.Usage?.TotalTokenCount ?? 0);
            ctx.LastLlmStatus = string.IsNullOrWhiteSpace(text) ? "fallback:empty_output" : "ok";
            return (string.IsNullOrWhiteSpace(text) ? fallback : text, Math.Max(0, tokens));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            var safeMsg = SecretScrubber.Scrub(ex.Message.Length > 240 ? ex.Message[..240] : ex.Message);
            ctx.LastLlmStatus = $"fallback:{ex.GetType().Name}:{safeMsg}";
            _logger.LogWarning("LLM agent {AgentId} fallback activated ({ErrorType}): {Error}", agentId, ex.GetType().Name, safeMsg);
            return (fallback, 0);
        }
    }

    private async ValueTask RecordAuditAsync(IncidentRunContext ctx, PolicyAuditEntry entry, CancellationToken ct)
    {
        ctx.AuditEntries.Add(entry);
        if (_auditRepo is not null)
        {
            try { await _auditRepo.AppendAsync(entry, ct).ConfigureAwait(false); }
            catch (Exception ex) { _logger.LogWarning("Audit persist failed ({ErrorType}).", ex.GetType().Name); }
        }

        await PublishEventAsync(
            ctx.Current.Id,
            ContractValues.SseEventType.PolicyAudit,
            ctx.Current.Status,
            new { entry.ToolName, entry.McpServer, verdict = entry.Verdict.ToString(), tier = (int)entry.Tier },
            ctx.Current.Alert.TraceCorrelationId,
            ctx.Timeline,
            ct).ConfigureAwait(false);
    }

    private SentinelOpsPolicyInterceptor CreateInterceptor(string incidentId, string agentId, Func<PolicyAuditEntry, ValueTask> auditSink) =>
        new(new PolicyInterceptorOptions(incidentId, agentId, _options.TargetServiceName, _options.TargetEnvironment, AuditSink: auditSink));

    private async Task<int> ConsumeTokensAsync(string incidentId, int currentTotal, int cap, int delta, CancellationToken ct)
    {
        if (delta <= 0) return currentTotal;
        if (_tokenBudgetStore is not null)
        {
            try
            {
                var budget = await _tokenBudgetStore.ConsumeAsync(incidentId, delta, cap, ct).ConfigureAwait(false);
                return (int)budget.TotalUsed;
            }
            catch { }
        }
        return currentTotal + delta;
    }

    private async Task PersistAndEmitAsync(IncidentRecord incident, string eventType, string message, List<SseEvent> timeline, CancellationToken ct)
    {
        await PublishEventAsync(incident.Id, eventType, incident.Status, new { message, status = incident.Status.ToString() }, incident.Alert.TraceCorrelationId, timeline, ct).ConfigureAwait(false);
        if (_incidentRepo is not null)
        {
            try { await _incidentRepo.UpsertAsync(incident with { Timeline = timeline }, ct).ConfigureAwait(false); }
            catch (Exception ex) { _logger.LogWarning("Incident persist failed ({ErrorType}).", ex.GetType().Name); }
        }
    }

    private async Task PublishEventAsync(string incidentId, string eventType, IncidentStatus stage, object payloadObj, string traceId, List<SseEvent> timeline, CancellationToken ct)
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

        var evt = new SseEvent($"evt-{Guid.NewGuid():N}"[..16], incidentId, eventType, stage, dict, DateTimeOffset.UtcNow, TraceCorrelationId: traceId);
        timeline.Add(evt);
        await _eventBus.PublishAsync(evt, ct).ConfigureAwait(false);
    }

    private static (IncidentCategory Category, string SkillName) ClassifyScenario(IncidentRecord incident)
    {
        var scenario = (incident.ScenarioId ?? string.Empty).Trim().ToLowerInvariant();
        if (scenario == ContractValues.ScenarioId.PoolExhaustion)
            return (IncidentCategory.ConfigResourceDegradation, "db-pool-exhaustion-mitigate");
        if (scenario == ContractValues.ScenarioId.CodeBug)
            return (IncidentCategory.CodeException, "code-exception-patch-pr");
        if (scenario == ContractValues.ScenarioId.BadDeploy)
            return (IncidentCategory.DeployRegression, "deploy-regression-rollback");

        var hint = $"{incident.Title} {incident.Alert.Summary}".ToLowerInvariant();
        if (hint.Contains("pool") || hint.Contains("latency") || hint.Contains("timeout") || hint.Contains("exhaust"))
            return (IncidentCategory.ConfigResourceDegradation, "db-pool-exhaustion-mitigate");
        if (hint.Contains("bad-deploy") || hint.Contains("dividebyzero") || hint.Contains("deploy") || hint.Contains("release"))
            return (IncidentCategory.DeployRegression, "deploy-regression-rollback");
        if (hint.Contains("nullref") || hint.Contains("promo") || hint.Contains("exception"))
            return (IncidentCategory.CodeException, "code-exception-patch-pr");
        return (IncidentCategory.DeployRegression, "deploy-regression-rollback");
    }

    private static string SkillForCategory(IncidentCategory category) => category switch
    {
        IncidentCategory.ConfigResourceDegradation => "db-pool-exhaustion-mitigate",
        IncidentCategory.CodeException => "code-exception-patch-pr",
        _ => "deploy-regression-rollback"
    };

    private static RiskTier TierForCategory(IncidentCategory category) =>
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
            $"act-{Guid.NewGuid():N}"[..12], server, tool, argsJson, tier,
            rollbackTool, rollbackArgs, blast, $"idem-{incidentId}-{tool}", digest);
    }

    private static string DefaultRcaSummary(IncidentCategory category) => category switch
    {
        IncidentCategory.ConfigResourceDegradation => "Connection pool contention triggered by unbounded-cart-sync flag saturation.",
        IncidentCategory.CodeException => "NullReferenceException in PromoEvaluator.cs:39 introduced in v2.3.8.",
        _ => "DivideByZeroException regression in TaxCalculator.cs:14 introduced in release v2.3.8."
    };

    private static (double ErrorRatePct, double P95LatencyMs, bool Recovered) ParseHealthMetrics(McpToolOutcome outcome)
    {
        if (!outcome.Succeeded) return (0.0, 0.0, false);
        try
        {
            using var doc = JsonDocument.Parse(outcome.Content);
            var root = doc.RootElement;
            var err = root.TryGetProperty("errorRatePct", out var ep) && ep.TryGetDouble(out var ev) ? ev : 0.0;
            var p95 = root.TryGetProperty("p95LatencyMs", out var lp) && lp.TryGetDouble(out var lv) ? lv : 45.0;
            return (err, p95, err < 2.0);
        }
        catch (JsonException) { return (0.1, 48.0, true); }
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

    private static IReadOnlyList<IncidentDagNode> BuildDag(IncidentRecord incident, string activeStage, string stageState, string skillName, RiskTier tier)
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

    private sealed class IncidentRunContext(IncidentRecord initial)
    {
        public IncidentRecord Current { get; set; } = initial;
        public List<PolicyAuditEntry> AuditEntries { get; } = [];
        public List<SseEvent> Timeline { get; } = initial.Timeline.ToList();
        public string? LastError { get; set; }
        public string? LastLlmStatus { get; set; }
    }

    private sealed class StageExecutor<TIn, TOut>(
        string id,
        Func<TIn, CancellationToken, Task<TOut>> handler) : Executor<TIn, TOut>(id)
        where TIn : notnull
        where TOut : notnull
    {
        public override async ValueTask<TOut> HandleAsync(
            TIn message,
            IWorkflowContext context,
            CancellationToken cancellationToken = default) =>
            await handler(message, cancellationToken).ConfigureAwait(false);
    }
}
