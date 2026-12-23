using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using A2A;

namespace SentinelOps.A2A.Hosting;

/// <summary>
/// Tracks verified ownership of A2A task IDs by authenticated caller principal (<c>sub</c>).
/// Never trusts client-supplied task metadata or tenant strings.
/// </summary>
public interface ITaskOwnershipRegistry
{
    void RecordOwner(string taskId, string principalId);
    string? GetOwner(string taskId);
    IReadOnlySet<string> GetTasksForOwner(string principalId);
}

public sealed class InMemoryTaskOwnershipRegistry : ITaskOwnershipRegistry
{
    private readonly ConcurrentDictionary<string, string> _taskToOwner = new(StringComparer.Ordinal);

    public void RecordOwner(string taskId, string principalId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskId);
        ArgumentException.ThrowIfNullOrWhiteSpace(principalId);
        _taskToOwner.TryAdd(taskId, principalId);
    }

    public string? GetOwner(string taskId) =>
        _taskToOwner.TryGetValue(taskId, out var owner) ? owner : null;

    public IReadOnlySet<string> GetTasksForOwner(string principalId)
    {
        if (string.IsNullOrWhiteSpace(principalId))
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }

        var owned = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (taskId, owner) in _taskToOwner)
        {
            if (string.Equals(owner, principalId, StringComparison.Ordinal))
            {
                owned.Add(taskId);
            }
        }
        return owned;
    }
}

/// <summary>
/// Fail-closed <see cref="ITaskAuthorization"/> bound to a verified <see cref="ClaimsPrincipal"/>.
/// Conceals inaccessible or cross-principal tasks by throwing <see cref="A2AException"/> with
/// <see cref="A2AErrorCode.TaskNotFound"/>.
/// </summary>
public sealed class PrincipalTaskAuthorization : ITaskAuthorization
{
    private readonly string? _principalId;
    private readonly ITaskOwnershipRegistry _ownership;

    public PrincipalTaskAuthorization(ClaimsPrincipal? principal, ITaskOwnershipRegistry ownership)
    {
        ArgumentNullException.ThrowIfNull(ownership);
        _ownership = ownership;
        _principalId = ResolveVerifiedPrincipalId(principal);
    }

    public bool IsAuthenticated => _principalId is not null;

    public static string? ResolveVerifiedPrincipalId(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        var id = principal.FindFirst("sub")?.Value
            ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return string.IsNullOrWhiteSpace(id) ? null : id.Trim();
    }

    public ValueTask OnTaskCreatedAsync(string taskId, CancellationToken cancellationToken = default)
    {
        var principal = RequireAuthenticatedPrincipal();
        _ownership.RecordOwner(taskId, principal);
        return ValueTask.CompletedTask;
    }

    public ValueTask AuthorizeAsync(string taskId, A2ATaskOperation operation, CancellationToken cancellationToken = default)
    {
        var principal = RequireAuthenticatedPrincipal();
        var owner = _ownership.GetOwner(taskId);
        if (owner is null || !string.Equals(owner, principal, StringComparison.Ordinal))
        {
            throw new A2AException("Task not found.", A2AErrorCode.TaskNotFound);
        }

        return ValueTask.CompletedTask;
    }

    public async Task<ListTasksResponse> ListTasksAsync(
        ITaskStore taskStore,
        ListTasksRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(taskStore);
        ArgumentNullException.ThrowIfNull(request);

        var principal = _principalId;
        if (principal is null)
        {
            return new ListTasksResponse
            {
                Tasks = [],
                NextPageToken = string.Empty,
                PageSize = 0,
                TotalSize = 0
            };
        }

        var ownedIds = _ownership.GetTasksForOwner(principal);
        if (ownedIds.Count == 0)
        {
            return new ListTasksResponse
            {
                Tasks = [],
                NextPageToken = string.Empty,
                PageSize = 0,
                TotalSize = 0
            };
        }

        var fetchAll = new ListTasksRequest
        {
            ContextId = request.ContextId,
            Status = request.Status,
            StatusTimestampAfter = request.StatusTimestampAfter,
            HistoryLength = request.HistoryLength,
            IncludeArtifacts = request.IncludeArtifacts,
            PageSize = 100
        };

        var visible = new List<AgentTask>();
        string? cursor = null;
        do
        {
            fetchAll.PageToken = cursor;
            var batch = await taskStore.ListTasksAsync(fetchAll, cancellationToken).ConfigureAwait(false);
            foreach (var task in batch.Tasks)
            {
                if (ownedIds.Contains(task.Id))
                {
                    visible.Add(task);
                }
            }
            cursor = string.IsNullOrEmpty(batch.NextPageToken) ? null : batch.NextPageToken;
        }
        while (cursor is not null);

        var startIndex = 0;
        if (!string.IsNullOrEmpty(request.PageToken) &&
            (!int.TryParse(request.PageToken, NumberStyles.None, CultureInfo.InvariantCulture, out startIndex) || startIndex < 0))
        {
            throw new A2AException($"Invalid pageToken: {request.PageToken}", A2AErrorCode.InvalidParams);
        }

        var pageSize = request.PageSize is > 0 ? request.PageSize.Value : 50;
        var page = visible.Skip(startIndex).Take(pageSize).ToList();
        var nextIndex = startIndex + page.Count;

        return new ListTasksResponse
        {
            Tasks = page,
            PageSize = page.Count,
            TotalSize = visible.Count,
            NextPageToken = nextIndex < visible.Count ? nextIndex.ToString(CultureInfo.InvariantCulture) : string.Empty
        };
    }

    private string RequireAuthenticatedPrincipal() =>
        _principalId ?? throw new A2AException("Task not found.", A2AErrorCode.TaskNotFound);
}
