using System.Collections.Concurrent;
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
