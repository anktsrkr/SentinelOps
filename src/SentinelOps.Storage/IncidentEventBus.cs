using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;
using SentinelOps.Contracts;

namespace SentinelOps.Storage;

/// <summary>
/// Lightweight in-process pub/sub event bus for SSE fan-out on single-instance IIS hosting.
/// </summary>
public interface IIncidentEventBus
{
    ValueTask PublishAsync(SseEvent evt, CancellationToken cancellationToken = default);
    IAsyncEnumerable<SseEvent> SubscribeAsync(CancellationToken cancellationToken = default);
}

public sealed class InProcessIncidentEventBus : IIncidentEventBus
{
    private readonly ConcurrentDictionary<Guid, Channel<SseEvent>> _subscribers = new();

    public ValueTask PublishAsync(SseEvent evt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evt);
        foreach (var channel in _subscribers.Values)
        {
            channel.Writer.TryWrite(evt);
        }
        return ValueTask.CompletedTask;
    }

    public async IAsyncEnumerable<SseEvent> SubscribeAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<SseEvent>(new BoundedChannelOptions(128)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropOldest
        });

        _subscribers[id] = channel;
        try
        {
            await foreach (var item in channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return item;
            }
        }
        finally
        {
            _subscribers.TryRemove(id, out _);
            channel.Writer.TryComplete();
        }
    }
}

/// <summary>
/// Cross-host bounded SSE event log stored in Upstash Redis over HTTPS REST 443.
/// Enables <c>SentinelOps.Host.Agents</c> and <c>SentinelOps.Host.Web</c> on separate IIS sites
/// to share real-time incident timeline events without raw TCP pub/sub.
/// </summary>
public sealed class UpstashEventLog(UpstashRedisClient client, string listKey = "sentinelops:sse:events", int maxEntries = 120)
{
    private static readonly TimeSpan KeyTtl = TimeSpan.FromDays(2);

    public async Task PublishAsync(SseEvent evt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evt);
        var json = JsonSerializer.Serialize(evt, SentinelOpsJson.DefaultOptions);
        await client.ExecuteCommandAsync(["RPUSH", listKey, json], cancellationToken).ConfigureAwait(false);
        await client.ExecuteCommandAsync(["LTRIM", listKey, -maxEntries, -1], cancellationToken).ConfigureAwait(false);
        await client.ExecuteCommandAsync(["EXPIRE", listKey, (int)KeyTtl.TotalSeconds], cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<SseEvent>> ListRecentAsync(int count = 50, CancellationToken cancellationToken = default)
    {
        var bounded = Math.Clamp(count, 1, maxEntries);
        var result = await client.ExecuteCommandAsync(["LRANGE", listKey, -bounded, -1], cancellationToken).ConfigureAwait(false);
        if (result.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var events = new List<SseEvent>();
        foreach (var item in result.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                continue;
            }
            var raw = item.GetString();
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }
            try
            {
                var evt = JsonSerializer.Deserialize<SseEvent>(raw, SentinelOpsJson.DefaultOptions);
                if (evt is not null)
                {
                    events.Add(evt);
                }
            }
            catch (JsonException)
            {
                // Ignore malformed historical entries.
            }
        }
        return events;
    }
}

/// <summary>
/// Composite event bus that fans out immediately in-process and mirrors to Upstash Redis when configured.
/// </summary>
public sealed class CompositeIncidentEventBus(
    IIncidentEventBus localBus,
    UpstashEventLog? redisEventLog = null) : IIncidentEventBus
{
    public async ValueTask PublishAsync(SseEvent evt, CancellationToken cancellationToken = default)
    {
        await localBus.PublishAsync(evt, cancellationToken).ConfigureAwait(false);
        if (redisEventLog is not null)
        {
            try
            {
                await redisEventLog.PublishAsync(evt, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort cross-host fan-out; Postgres remains source of truth.
            }
        }
    }

    public IAsyncEnumerable<SseEvent> SubscribeAsync(CancellationToken cancellationToken = default) =>
        localBus.SubscribeAsync(cancellationToken);
}
