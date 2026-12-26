using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Agents.AI.Workflows;
using Microsoft.Agents.AI.Workflows.Checkpointing;
using SentinelOps.Contracts;
using SentinelOps.Storage;

namespace SentinelOps.Host.Agents;

/// <summary>
/// PostgreSQL-backed <see cref="JsonCheckpointStore"/> for durable Microsoft Agent Framework
/// workflow checkpointing across IIS app pool recycles and host restarts.
/// </summary>
public sealed class PostgresJsonCheckpointStore : JsonCheckpointStore
{
    private readonly PostgresCheckpointStore _store;

    public PostgresJsonCheckpointStore(PostgresCheckpointStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    public static JsonSerializerOptions CreateJsonOptions() =>
        new(SentinelOpsJson.DefaultOptions)
        {
            // Required by MAF JsonMarshaller for PostgreSQL jsonb, which does not preserve object key order.
            AllowOutOfOrderMetadataProperties = true,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver()
        };

    public override async ValueTask<CheckpointInfo> CreateCheckpointAsync(
        string sessionId,
        JsonElement value,
        CheckpointInfo? parent = null)
    {
        var key = new CheckpointInfo(sessionId, Guid.NewGuid().ToString("N"));
        var checkpoint = new WorkflowCheckpoint(
            WorkflowId: sessionId,
            CheckpointId: key.CheckpointId,
            ParentCheckpointId: parent?.CheckpointId,
            Stage: "maf-checkpoint",
            StateJson: value.GetRawText(),
            CreatedAt: DateTimeOffset.UtcNow);

        await _store.SaveAsync(checkpoint).ConfigureAwait(false);
        return key;
    }

    public override async ValueTask<JsonElement> RetrieveCheckpointAsync(
        string sessionId,
        CheckpointInfo key)
    {
        var checkpoint = await _store.GetByIdAsync(sessionId, key.CheckpointId).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Checkpoint '{key.CheckpointId}' not found for session '{sessionId}'.");

        using var doc = JsonDocument.Parse(checkpoint.StateJson);
        return doc.RootElement.Clone();
    }

    public override async ValueTask<IEnumerable<CheckpointInfo>> RetrieveIndexAsync(
        string sessionId,
        CheckpointInfo? withParent = null)
    {
        var items = await _store.ListByWorkflowAsync(sessionId, withParent?.CheckpointId).ConfigureAwait(false);
        return items.Select(x => new CheckpointInfo(x.WorkflowId, x.CheckpointId)).ToArray();
    }
}
