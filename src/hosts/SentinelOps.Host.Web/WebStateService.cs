using System.Collections.Concurrent;
using SentinelOps.Contracts;
using SentinelOps.Policy;
using SentinelOps.Storage;

namespace SentinelOps.Host.Web;

/// <summary>
/// Persists and queries SentinelOps incidents, approvals, and policy audit logs.
/// Uses Neon Postgres repositories when <c>NEON_DATABASE_URL</c> is configured,
/// and falls back cleanly to in-memory collections for tests or offline dev.
/// </summary>
public sealed class WebStateService
{
    private readonly IncidentRepository? _incidentRepo;
    private readonly ApprovalRepository? _approvalRepo;
    private readonly PolicyAuditRepository? _auditRepo;
    private readonly IIncidentEventBus _eventBus;
    private readonly UpstashEventLog? _redisEventLog;
    private readonly ILogger<WebStateService> _logger;

    private readonly ConcurrentDictionary<string, IncidentRecord> _incidents = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ApprovalRequest> _approvals = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<PolicyAuditEntry> _audit = new();

    public WebStateService(
        IIncidentEventBus eventBus,
        ILogger<WebStateService> logger,
        IncidentRepository? incidentRepo = null,
        ApprovalRepository? approvalRepo = null,
        PolicyAuditRepository? auditRepo = null,
        UpstashEventLog? redisEventLog = null)
    {
        _eventBus = eventBus;
        _logger = logger;
        _incidentRepo = incidentRepo;
        _approvalRepo = approvalRepo;
        _auditRepo = auditRepo;
        _redisEventLog = redisEventLog;
    }

    public bool IsPostgresBacked => _incidentRepo is not null;
    public UpstashEventLog? RedisEventLog => _redisEventLog;
    public IIncidentEventBus EventBus => _eventBus;

    public async Task SaveIncidentAsync(IncidentRecord incident, CancellationToken ct = default)
    {
        _incidents[incident.Id] = incident;
        if (incident.Approval is not null)
        {
            _approvals[incident.Approval.Id] = incident.Approval;
        }

        if (_incidentRepo is not null)
        {
            try
            {
                await _incidentRepo.UpsertAsync(incident, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres incident upsert failed ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    public async Task SaveApprovalAsync(ApprovalRequest approval, CancellationToken ct = default)
    {
        _approvals[approval.Id] = approval;
        if (_approvalRepo is not null)
        {
            try
            {
                await _approvalRepo.CreateAsync(approval, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres approval create failed ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    public async Task<ApprovalRequest?> GetApprovalAsync(string approvalId, CancellationToken ct = default)
    {
        if (_approvalRepo is not null)
        {
            try
            {
                var found = await _approvalRepo.GetByIdAsync(approvalId, ct).ConfigureAwait(false);
                if (found is not null) return found;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres approval lookup failed ({ErrorType}).", ex.GetType().Name);
            }
        }

        if (_approvals.TryGetValue(approvalId, out var mem))
        {
            return mem;
        }

        var inc = _incidents.Values.FirstOrDefault(i => string.Equals(i.Approval?.Id, approvalId, StringComparison.Ordinal));
        return inc?.Approval;
    }

    public async Task<(bool Accepted, string? Error, int StatusCode)> TryRecordApprovalDecisionAsync(
        ApprovalDecision decision,
        CancellationToken ct = default)
    {
        var existing = await GetApprovalAsync(decision.ApprovalId, ct).ConfigureAwait(false);
        if (existing is null)
        {
            return (false, "Approval request not found.", StatusCodes.Status404NotFound);
        }

        if (!PayloadDigest.VerifyConstantTime(existing.PayloadSha256, decision.PayloadSha256))
        {
            return (false, "SHA-256 payload digest mismatch; blocked fail-closed.", StatusCodes.Status409Conflict);
        }

        if (existing.Status != ApprovalStatus.Pending)
        {
            return (false, $"Approval already {existing.Status}.", StatusCodes.Status409Conflict);
        }

        if (existing.ExpiresAt <= decision.DecidedAt)
        {
            return (false, "Approval request has expired.", StatusCodes.Status409Conflict);
        }

        if (_approvalRepo is not null)
        {
            var updated = await _approvalRepo.TryRecordDecisionAsync(decision, ct).ConfigureAwait(false);
            if (!updated)
            {
                return (false, "Approval decision rejected (stale, expired, or digest mismatch).", StatusCodes.Status409Conflict);
            }
        }

        var next = existing with
        {
            Status = decision.Approved ? ApprovalStatus.Approved : ApprovalStatus.Rejected,
            DecidedBy = decision.Actor,
            DecisionChannel = decision.Channel,
            Rationale = decision.Rationale
        };
        _approvals[next.Id] = next;

        return (true, null, StatusCodes.Status200OK);
    }

    public async Task<IncidentRecord?> GetIncidentAsync(string incidentId, CancellationToken ct = default)
    {
        if (_incidentRepo is not null)
        {
            try
            {
                var found = await _incidentRepo.GetByIdAsync(incidentId, ct).ConfigureAwait(false);
                if (found is not null)
                {
                    _incidents[found.Id] = found;
                    if (found.Approval is not null) _approvals[found.Approval.Id] = found.Approval;
                    return found;
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres incident lookup failed ({ErrorType}).", ex.GetType().Name);
            }
        }

        return _incidents.TryGetValue(incidentId, out var mem) ? mem : null;
    }

    public async Task<IReadOnlyList<IncidentRecord>> ListIncidentsAsync(int limit = 100, CancellationToken ct = default)
    {
        if (_incidentRepo is not null)
        {
            try
            {
                return await _incidentRepo.ListAsync(limit, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres incident list failed ({ErrorType}).", ex.GetType().Name);
            }
        }

        return _incidents.Values
            .OrderByDescending(i => i.StartedAt)
            .Take(Math.Clamp(limit, 1, 500))
            .ToArray();
    }

    public async Task AppendAuditEntriesAsync(IEnumerable<PolicyAuditEntry> entries, CancellationToken ct = default)
    {
        foreach (var entry in entries)
        {
            _audit.Enqueue(entry);
            while (_audit.Count > 500 && _audit.TryDequeue(out _)) { }
        }

        if (_auditRepo is not null)
        {
            foreach (var entry in entries)
            {
                try
                {
                    await _auditRepo.AppendAsync(entry, ct).ConfigureAwait(false);
                }
                catch
                {
                    // Entry may already have been persisted directly by SentinelOps.Host.Agents.
                }
            }
        }
    }

    public async Task<IReadOnlyList<PolicyAuditEntry>> ListAuditAsync(int limit = 200, CancellationToken ct = default)
    {
        if (_auditRepo is not null)
        {
            try
            {
                return await _auditRepo.ListRecentAsync(limit, cancellationToken: ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Postgres audit list failed ({ErrorType}).", ex.GetType().Name);
            }
        }

        return _audit
            .OrderByDescending(a => a.Timestamp)
            .Take(Math.Clamp(limit, 1, 500))
            .ToArray();
    }

    public async Task PublishEventAsync(SseEvent evt, CancellationToken ct = default)
    {
        await _eventBus.PublishAsync(evt, ct).ConfigureAwait(false);
    }
}
