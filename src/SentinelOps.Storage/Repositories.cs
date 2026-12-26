using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using SentinelOps.Contracts;

namespace SentinelOps.Storage;

public sealed class IncidentRepository(PostgresConnectionFactory connectionFactory)
{
    public async Task UpsertAsync(IncidentRecord incident, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        var json = JsonSerializer.Serialize(incident, SentinelOpsJson.DefaultOptions);

        const string sql = """
            INSERT INTO incidents (
                id, title, scenario_id, status, category, severity, service_name,
                alert_fingerprint, trace_correlation_id, started_at, resolved_at,
                mttr_seconds, tokens_used, token_budget, payload_json, updated_at
            ) VALUES (
                @id, @title, @scenario_id, @status, @category, @severity, @service_name,
                @alert_fingerprint, @trace_correlation_id, @started_at, @resolved_at,
                @mttr_seconds, @tokens_used, @token_budget, @payload_json, NOW()
            )
            ON CONFLICT (id) DO UPDATE SET
                title = EXCLUDED.title,
                scenario_id = EXCLUDED.scenario_id,
                status = EXCLUDED.status,
                category = EXCLUDED.category,
                severity = EXCLUDED.severity,
                service_name = EXCLUDED.service_name,
                alert_fingerprint = EXCLUDED.alert_fingerprint,
                trace_correlation_id = EXCLUDED.trace_correlation_id,
                resolved_at = EXCLUDED.resolved_at,
                mttr_seconds = EXCLUDED.mttr_seconds,
                tokens_used = EXCLUDED.tokens_used,
                token_budget = EXCLUDED.token_budget,
                payload_json = EXCLUDED.payload_json,
                updated_at = NOW();
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", incident.Id);
        cmd.Parameters.AddWithValue("title", incident.Title);
        cmd.Parameters.AddWithValue("scenario_id", (object?)incident.ScenarioId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("status", incident.Status.ToString());
        cmd.Parameters.AddWithValue("category", incident.Category.ToString());
        cmd.Parameters.AddWithValue("severity", incident.Severity);
        cmd.Parameters.AddWithValue("service_name", incident.ServiceName);
        cmd.Parameters.AddWithValue("alert_fingerprint", incident.Alert.AlertFingerprint);
        cmd.Parameters.AddWithValue("trace_correlation_id", incident.Alert.TraceCorrelationId);
        cmd.Parameters.AddWithValue("started_at", incident.StartedAt);
        cmd.Parameters.AddWithValue("resolved_at", (object?)incident.ResolvedAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("mttr_seconds", (object?)incident.MttrSeconds ?? DBNull.Value);
        cmd.Parameters.AddWithValue("tokens_used", incident.TokensUsed);
        cmd.Parameters.AddWithValue("token_budget", incident.TokenBudget);
        cmd.Parameters.Add(new NpgsqlParameter("payload_json", NpgsqlDbType.Jsonb) { Value = json });

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IncidentRecord?> GetByIdAsync(string incidentId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(incidentId);

        const string sql = "SELECT payload_json::text FROM incidents WHERE id = @id;";
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", incidentId);

        var raw = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
        return raw is null ? null : JsonSerializer.Deserialize<IncidentRecord>(raw, SentinelOpsJson.DefaultOptions);
    }

    public async Task<IReadOnlyList<IncidentRecord>> ListAsync(int limit = 100, CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(limit, 1, 500);
        const string sql = "SELECT payload_json::text FROM incidents ORDER BY started_at DESC LIMIT @limit;";

        var results = new List<IncidentRecord>();
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", bounded);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var record = JsonSerializer.Deserialize<IncidentRecord>(reader.GetString(0), SentinelOpsJson.DefaultOptions);
            if (record is not null)
            {
                results.Add(record);
            }
        }

        return results;
    }
}

public sealed class ApprovalRepository(PostgresConnectionFactory connectionFactory)
{
    public async Task CreateAsync(ApprovalRequest approval, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(approval);
        var actionJson = JsonSerializer.Serialize(approval.Action, SentinelOpsJson.DefaultOptions);

        const string sql = """
            INSERT INTO approval_requests (
                id, incident_id, payload_sha256, tier, status, action_json, requested_at, expires_at
            ) VALUES (
                @id, @incident_id, @payload_sha256, @tier, @status, @action_json, @requested_at, @expires_at
            );
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", approval.Id);
        cmd.Parameters.AddWithValue("incident_id", approval.IncidentId);
        cmd.Parameters.AddWithValue("payload_sha256", approval.PayloadSha256);
        cmd.Parameters.AddWithValue("tier", (short)approval.Tier);
        cmd.Parameters.AddWithValue("status", approval.Status.ToString());
        cmd.Parameters.Add(new NpgsqlParameter("action_json", NpgsqlDbType.Jsonb) { Value = actionJson });
        cmd.Parameters.AddWithValue("requested_at", approval.RequestedAt);
        cmd.Parameters.AddWithValue("expires_at", approval.ExpiresAt);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<ApprovalRequest?> GetByIdAsync(string approvalId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(approvalId);

        const string sql = """
            SELECT id, incident_id, action_json::text, payload_sha256, tier, status,
                   requested_at, expires_at, decided_by, decision_channel, rationale
            FROM approval_requests
            WHERE id = @id;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", approvalId);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var action = JsonSerializer.Deserialize<RemediationAction>(reader.GetString(2), SentinelOpsJson.DefaultOptions)
            ?? throw new InvalidOperationException($"Corrupt action_json for approval {approvalId}.");

        return new ApprovalRequest(
            Id: reader.GetString(0),
            IncidentId: reader.GetString(1),
            Action: action,
            PayloadSha256: reader.GetString(3),
            Tier: (RiskTier)reader.GetInt16(4),
            Status: Enum.Parse<ApprovalStatus>(reader.GetString(5)),
            RequestedAt: reader.GetFieldValue<DateTimeOffset>(6),
            ExpiresAt: reader.GetFieldValue<DateTimeOffset>(7),
            DecidedBy: reader.IsDBNull(8) ? null : reader.GetString(8),
            DecisionChannel: reader.IsDBNull(9) ? null : reader.GetString(9),
            Rationale: reader.IsDBNull(10) ? null : reader.GetString(10));
    }

    /// <summary>
    /// Atomically transitions a Pending, unexpired approval matching <paramref name="decision"/>'s
    /// <see cref="ApprovalDecision.PayloadSha256"/> to Approved or Rejected. Returns false on stale,
    /// expired, mismatched-digest, or duplicate decisions.
    /// </summary>
    public async Task<bool> TryRecordDecisionAsync(ApprovalDecision decision, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decision);
        var nextStatus = decision.Approved ? ApprovalStatus.Approved : ApprovalStatus.Rejected;

        const string sql = """
            UPDATE approval_requests
            SET status = @next_status,
                decided_by = @decided_by,
                decision_channel = @decision_channel,
                rationale = @rationale,
                decided_at = @decided_at
            WHERE id = @id
              AND status = 'Pending'
              AND expires_at > @decided_at
              AND payload_sha256 = @payload_sha256;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", decision.ApprovalId);
        cmd.Parameters.AddWithValue("next_status", nextStatus.ToString());
        cmd.Parameters.AddWithValue("decided_by", decision.Actor);
        cmd.Parameters.AddWithValue("decision_channel", decision.Channel);
        cmd.Parameters.AddWithValue("rationale", (object?)decision.Rationale ?? DBNull.Value);
        cmd.Parameters.AddWithValue("decided_at", decision.DecidedAt);
        cmd.Parameters.AddWithValue("payload_sha256", decision.PayloadSha256);

        return await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1;
    }
}

public sealed class PolicyAuditRepository(PostgresConnectionFactory connectionFactory)
{
    public async Task AppendAsync(PolicyAuditEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        const string sql = """
            INSERT INTO policy_audit_log (
                id, incident_id, agent_id, mcp_server, tool_name, tier, verdict,
                args_redacted_json, idempotency_key, latency_ms, tokens_used, occurred_at
            ) VALUES (
                @id, @incident_id, @agent_id, @mcp_server, @tool_name, @tier, @verdict,
                @args_redacted_json, @idempotency_key, @latency_ms, @tokens_used, @occurred_at
            );
            """;

        var argsJson = string.IsNullOrWhiteSpace(entry.ArgsRedactedJson) ? "{}" : entry.ArgsRedactedJson;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", entry.Id);
        cmd.Parameters.AddWithValue("incident_id", entry.IncidentId);
        cmd.Parameters.AddWithValue("agent_id", entry.AgentId);
        cmd.Parameters.AddWithValue("mcp_server", entry.McpServer);
        cmd.Parameters.AddWithValue("tool_name", entry.ToolName);
        cmd.Parameters.AddWithValue("tier", (short)entry.Tier);
        cmd.Parameters.AddWithValue("verdict", entry.Verdict.ToString());
        cmd.Parameters.Add(new NpgsqlParameter("args_redacted_json", NpgsqlDbType.Jsonb) { Value = argsJson });
        cmd.Parameters.AddWithValue("idempotency_key", entry.IdempotencyKey);
        cmd.Parameters.AddWithValue("latency_ms", entry.LatencyMs);
        cmd.Parameters.AddWithValue("tokens_used", entry.TokensUsed);
        cmd.Parameters.AddWithValue("occurred_at", entry.Timestamp);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<PolicyAuditEntry>> ListRecentAsync(
        int limit = 200,
        string? incidentId = null,
        CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(limit, 1, 1000);
        var sql = incidentId is null
            ? """
              SELECT id, incident_id, agent_id, mcp_server, tool_name, tier, verdict,
                     args_redacted_json::text, idempotency_key, latency_ms, tokens_used, occurred_at
              FROM policy_audit_log
              ORDER BY occurred_at DESC
              LIMIT @limit;
              """
            : """
              SELECT id, incident_id, agent_id, mcp_server, tool_name, tier, verdict,
                     args_redacted_json::text, idempotency_key, latency_ms, tokens_used, occurred_at
              FROM policy_audit_log
              WHERE incident_id = @incident_id
              ORDER BY occurred_at DESC
              LIMIT @limit;
              """;

        var results = new List<PolicyAuditEntry>();
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", bounded);
        if (incidentId is not null)
        {
            cmd.Parameters.AddWithValue("incident_id", incidentId);
        }

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new PolicyAuditEntry(
                Id: reader.GetString(0),
                IncidentId: reader.GetString(1),
                AgentId: reader.GetString(2),
                McpServer: reader.GetString(3),
                ToolName: reader.GetString(4),
                Tier: (RiskTier)reader.GetInt16(5),
                Verdict: Enum.Parse<PolicyVerdict>(reader.GetString(6)),
                ArgsRedactedJson: reader.GetString(7),
                IdempotencyKey: reader.GetString(8),
                LatencyMs: reader.GetInt64(9),
                TokensUsed: reader.GetInt32(10),
                Timestamp: reader.GetFieldValue<DateTimeOffset>(11)));
        }

        return results;
    }
}

public sealed class OutboxRepository(PostgresConnectionFactory connectionFactory)
{
    public async Task EnqueueAsync(SseEvent evt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evt);
        var payloadJson = JsonSerializer.Serialize(evt.Payload, SentinelOpsJson.DefaultOptions);

        const string sql = """
            INSERT INTO outbox_events (
                event_id, incident_id, event_type, stage, payload_json, trace_correlation_id, occurred_at
            ) VALUES (
                @event_id, @incident_id, @event_type, @stage, @payload_json, @trace_correlation_id, @occurred_at
            )
            ON CONFLICT (event_id) DO NOTHING;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("event_id", evt.EventId);
        cmd.Parameters.AddWithValue("incident_id", evt.IncidentId);
        cmd.Parameters.AddWithValue("event_type", evt.Type);
        cmd.Parameters.AddWithValue("stage", evt.Stage.ToString());
        cmd.Parameters.Add(new NpgsqlParameter("payload_json", NpgsqlDbType.Jsonb) { Value = payloadJson });
        cmd.Parameters.AddWithValue("trace_correlation_id", (object?)evt.TraceCorrelationId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("occurred_at", evt.Timestamp);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<SseEvent>> ListUnpublishedAsync(int limit = 50, CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(limit, 1, 500);
        const string sql = """
            SELECT event_id, incident_id, event_type, stage, payload_json::text, trace_correlation_id, occurred_at
            FROM outbox_events
            WHERE published_at IS NULL
            ORDER BY occurred_at ASC
            LIMIT @limit;
            """;

        var results = new List<SseEvent>();
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", bounded);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var payload = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(reader.GetString(4), SentinelOpsJson.DefaultOptions)
                ?? new Dictionary<string, JsonElement>();

            results.Add(new SseEvent(
                EventId: reader.GetString(0),
                IncidentId: reader.GetString(1),
                Type: reader.GetString(2),
                Stage: Enum.Parse<IncidentStatus>(reader.GetString(3)),
                Payload: payload,
                Timestamp: reader.GetFieldValue<DateTimeOffset>(6),
                TraceCorrelationId: reader.IsDBNull(5) ? null : reader.GetString(5)));
        }

        return results;
    }

    public async Task MarkPublishedAsync(string eventId, CancellationToken cancellationToken = default)
    {
        const string sql = "UPDATE outbox_events SET published_at = NOW(), last_error = NULL WHERE event_id = @id;";
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", eventId);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RecordFailureAsync(string eventId, string error, CancellationToken cancellationToken = default)
    {
        const string sql = """
            UPDATE outbox_events
            SET attempts = attempts + 1,
                last_error = @error
            WHERE event_id = @id;
            """;
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", eventId);
        cmd.Parameters.AddWithValue("error", error.Length > 512 ? error[..512] : error);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }
}

public sealed record IdempotencyClaim(bool Acquired, string Status, string? ResponseJson);

public sealed class IdempotencyRepository(PostgresConnectionFactory connectionFactory)
{
    public async Task<IdempotencyClaim> TryClaimAsync(
        string key,
        string scope,
        string requestHash,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(requestHash);

        var expiresAt = DateTimeOffset.UtcNow.Add(ttl);
        const string insertSql = """
            INSERT INTO idempotency_keys (idempotency_key, scope, request_hash, status, expires_at)
            VALUES (@key, @scope, @hash, 'InProgress', @expires_at)
            ON CONFLICT (idempotency_key) DO NOTHING;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (var insertCmd = new NpgsqlCommand(insertSql, conn))
        {
            insertCmd.Parameters.AddWithValue("key", key);
            insertCmd.Parameters.AddWithValue("scope", scope);
            insertCmd.Parameters.AddWithValue("hash", requestHash);
            insertCmd.Parameters.AddWithValue("expires_at", expiresAt);
            if (await insertCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 1)
            {
                return new IdempotencyClaim(Acquired: true, Status: "InProgress", ResponseJson: null);
            }
        }

        const string selectSql = "SELECT status, response_json::text FROM idempotency_keys WHERE idempotency_key = @key;";
        await using var selectCmd = new NpgsqlCommand(selectSql, conn);
        selectCmd.Parameters.AddWithValue("key", key);
        await using var reader = await selectCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return new IdempotencyClaim(
                Acquired: false,
                Status: reader.GetString(0),
                ResponseJson: reader.IsDBNull(1) ? null : reader.GetString(1));
        }

        return new IdempotencyClaim(Acquired: false, Status: "Unknown", ResponseJson: null);
    }

    public async Task CompleteAsync(string key, string status, string? responseJson, CancellationToken cancellationToken = default)
    {
        const string sql = """
            UPDATE idempotency_keys
            SET status = @status,
                response_json = @response_json
            WHERE idempotency_key = @key;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("status", status);
        cmd.Parameters.Add(new NpgsqlParameter("response_json", NpgsqlDbType.Jsonb)
        {
            Value = responseJson is null ? DBNull.Value : responseJson
        });
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }
}

public sealed record WorkflowCheckpoint(
    string WorkflowId,
    string CheckpointId,
    string? ParentCheckpointId,
    string Stage,
    string StateJson,
    DateTimeOffset CreatedAt);

public sealed class PostgresCheckpointStore(PostgresConnectionFactory connectionFactory)
{
    public async Task SaveAsync(WorkflowCheckpoint checkpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        const string sql = """
            INSERT INTO workflow_checkpoints (
                workflow_id, checkpoint_id, parent_checkpoint_id, stage, state_json, created_at
            ) VALUES (
                @workflow_id, @checkpoint_id, @parent_checkpoint_id, @stage, @state_json, @created_at
            )
            ON CONFLICT (workflow_id, checkpoint_id) DO UPDATE SET
                stage = EXCLUDED.stage,
                state_json = EXCLUDED.state_json;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("workflow_id", checkpoint.WorkflowId);
        cmd.Parameters.AddWithValue("checkpoint_id", checkpoint.CheckpointId);
        cmd.Parameters.AddWithValue("parent_checkpoint_id", (object?)checkpoint.ParentCheckpointId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("stage", checkpoint.Stage);
        cmd.Parameters.Add(new NpgsqlParameter("state_json", NpgsqlDbType.Jsonb) { Value = checkpoint.StateJson });
        cmd.Parameters.AddWithValue("created_at", checkpoint.CreatedAt);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<WorkflowCheckpoint?> GetLatestAsync(string workflowId, CancellationToken cancellationToken = default)
    {
        const string sql = """
            SELECT workflow_id, checkpoint_id, parent_checkpoint_id, stage, state_json::text, created_at
            FROM workflow_checkpoints
            WHERE workflow_id = @workflow_id
            ORDER BY created_at DESC
            LIMIT 1;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("workflow_id", workflowId);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new WorkflowCheckpoint(
            reader.GetString(0),
            reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            reader.GetFieldValue<DateTimeOffset>(5));
    }

    public async Task<WorkflowCheckpoint?> GetByIdAsync(
        string workflowId,
        string checkpointId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workflowId);
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointId);

        const string sql = """
            SELECT workflow_id, checkpoint_id, parent_checkpoint_id, stage, state_json::text, created_at
            FROM workflow_checkpoints
            WHERE workflow_id = @workflow_id
              AND checkpoint_id = @checkpoint_id;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("workflow_id", workflowId);
        cmd.Parameters.AddWithValue("checkpoint_id", checkpointId);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        return new WorkflowCheckpoint(
            reader.GetString(0),
            reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            reader.GetFieldValue<DateTimeOffset>(5));
    }

    /// <summary>
    /// Lists checkpoints for a workflow in commit order (oldest first, newest last) as required by
    /// <c>Microsoft.Agents.AI.Workflows.Checkpointing.JsonCheckpointStore.RetrieveIndexAsync</c>.
    /// </summary>
    public async Task<IReadOnlyList<WorkflowCheckpoint>> ListByWorkflowAsync(
        string workflowId,
        string? parentCheckpointId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workflowId);

        var sql = parentCheckpointId is null
            ? """
              SELECT workflow_id, checkpoint_id, parent_checkpoint_id, stage, state_json::text, created_at
              FROM workflow_checkpoints
              WHERE workflow_id = @workflow_id
              ORDER BY created_at ASC, checkpoint_id ASC;
              """
            : """
              SELECT workflow_id, checkpoint_id, parent_checkpoint_id, stage, state_json::text, created_at
              FROM workflow_checkpoints
              WHERE workflow_id = @workflow_id
                AND parent_checkpoint_id = @parent_checkpoint_id
              ORDER BY created_at ASC, checkpoint_id ASC;
              """;

        var results = new List<WorkflowCheckpoint>();
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("workflow_id", workflowId);
        if (parentCheckpointId is not null)
        {
            cmd.Parameters.AddWithValue("parent_checkpoint_id", parentCheckpointId);
        }

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new WorkflowCheckpoint(
                reader.GetString(0),
                reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetFieldValue<DateTimeOffset>(5)));
        }

        return results;
    }
}
