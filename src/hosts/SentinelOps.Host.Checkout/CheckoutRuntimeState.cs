namespace SentinelOps.Host.Checkout;

public sealed class CheckoutRuntimeState
{
    private const int LatencySampleCapacity = 200;

    private readonly object _gate = new();
    private readonly double[] _latencySamples = new double[LatencySampleCapacity];
    private int _sampleCount;
    private int _sampleIndex;

    private string _releaseVersion = CheckoutReleases.KnownGood;
    private bool _badDeployEnabled;
    private bool _codeBugEnabled;
    private bool _poolExhaustionEnabled;
    private string? _lastErrorType;
    private DateTimeOffset? _lastErrorAtUtc;

    private long _totalRequests;
    private long _totalErrors;
    private long _totalPoolWaits;

    private readonly object _poolGate = new();
    private SemaphoreSlim _poolSemaphore = new(1, 1);
    private CancellationTokenSource _poolRecycleCts = new();
    private int _poolWaiters;

    public int PoolHoldDelayMs { get; init; } = 250;

    public string ReleaseVersion
    {
        get { lock (_gate) return _releaseVersion; }
    }

    public bool BadDeployEnabled
    {
        get { lock (_gate) return _badDeployEnabled; }
    }

    public bool CodeBugEnabled
    {
        get { lock (_gate) return _codeBugEnabled; }
    }

    public bool PoolExhaustionEnabled
    {
        get { lock (_gate) return _poolExhaustionEnabled; }
    }

    public int ActivePoolWaiters => Volatile.Read(ref _poolWaiters);

    public (string ReleaseVersion, bool BadDeploy, bool CodeBug, bool PoolExhaustion, string PrimaryFaultMode, IReadOnlyList<string> ActiveFaults) SnapshotFaultState()
    {
        lock (_gate)
        {
            var active = new List<string>(3);
            if (_badDeployEnabled) active.Add(CheckoutFaultModes.BadDeploy);
            if (_codeBugEnabled) active.Add(CheckoutFaultModes.CodeBug);
            if (_poolExhaustionEnabled) active.Add(CheckoutFaultModes.PoolExhaustion);

            var primary = active.Count > 0 ? active[0] : CheckoutFaultModes.None;
            return (_releaseVersion, _badDeployEnabled, _codeBugEnabled, _poolExhaustionEnabled, primary, active);
        }
    }

    public void SetReleaseVersion(string releaseVersion, bool? badDeployEnabled = null)
    {
        lock (_gate)
        {
            _releaseVersion = releaseVersion;
            if (badDeployEnabled.HasValue)
            {
                _badDeployEnabled = badDeployEnabled.Value;
            }
        }
    }

    public void SetFault(string faultMode, bool enabled, string? releaseVersion = null)
    {
        var normalized = CheckoutFaultModes.Normalize(faultMode);
        lock (_gate)
        {
            switch (normalized)
            {
                case CheckoutFaultModes.None:
                    _badDeployEnabled = false;
                    _codeBugEnabled = false;
                    _poolExhaustionEnabled = false;
                    break;
                case CheckoutFaultModes.BadDeploy:
                    _badDeployEnabled = enabled;
                    if (!string.IsNullOrWhiteSpace(releaseVersion))
                    {
                        _releaseVersion = releaseVersion.Trim();
                    }
                    else if (enabled)
                    {
                        _releaseVersion = CheckoutReleases.BadRelease;
                    }
                    break;
                case CheckoutFaultModes.CodeBug:
                    _codeBugEnabled = enabled;
                    break;
                case CheckoutFaultModes.PoolExhaustion:
                    _poolExhaustionEnabled = enabled;
                    break;
                default:
                    throw new ArgumentException($"Unsupported fault mode: '{faultMode}'.", nameof(faultMode));
            }
        }
    }

    public void ClearFaultForFlag(string flagKey)
    {
        lock (_gate)
        {
            switch (flagKey)
            {
                case CheckoutFlagKeys.TaxRoundingV2:
                    _badDeployEnabled = false;
                    break;
                case CheckoutFlagKeys.PromoV2:
                    _codeBugEnabled = false;
                    break;
                case CheckoutFlagKeys.UnboundedCartSync:
                    _poolExhaustionEnabled = false;
                    break;
            }
        }
    }

    public void RecordOutcome(double durationMs, string? errorType = null)
    {
        Interlocked.Increment(ref _totalRequests);
        if (errorType is not null)
        {
            Interlocked.Increment(ref _totalErrors);
        }

        lock (_gate)
        {
            _latencySamples[_sampleIndex] = durationMs;
            _sampleIndex = (_sampleIndex + 1) % LatencySampleCapacity;
            if (_sampleCount < LatencySampleCapacity)
            {
                _sampleCount++;
            }

            if (errorType is not null)
            {
                _lastErrorType = errorType;
                _lastErrorAtUtc = DateTimeOffset.UtcNow;
            }
        }
    }

    /// <summary>
    /// Simulates bounded connection-pool contention in an isolated semaphore so <c>/health</c>
    /// and Neon itself remain responsive. Immediately released by <see cref="RecyclePool"/>.
    /// </summary>
    public async Task<bool> AcquireSimulatedPoolContentionAsync(CancellationToken requestCancellation)
    {
        SemaphoreSlim semaphore;
        CancellationToken recycleToken;
        lock (_poolGate)
        {
            semaphore = _poolSemaphore;
            recycleToken = _poolRecycleCts.Token;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(requestCancellation, recycleToken);
        Interlocked.Increment(ref _totalPoolWaits);
        Interlocked.Increment(ref _poolWaiters);
        var waited = true;
        var acquired = false;
        try
        {
            await semaphore.WaitAsync(linked.Token).ConfigureAwait(false);
            acquired = true;
            var holdMs = Math.Clamp(PoolHoldDelayMs, 10, 2000);
            await Task.Delay(holdMs, linked.Token).ConfigureAwait(false);
            return waited;
        }
        catch (OperationCanceledException) when (recycleToken.IsCancellationRequested && !requestCancellation.IsCancellationRequested)
        {
            return waited;
        }
        finally
        {
            if (acquired)
            {
                try
                {
                    semaphore.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Replaced by concurrent recycle.
                }
            }

            Interlocked.Decrement(ref _poolWaiters);
        }
    }

    public int RecyclePool()
    {
        int releasedWaiters;
        CancellationTokenSource oldCts;
        lock (_poolGate)
        {
            releasedWaiters = ActivePoolWaiters;
            oldCts = _poolRecycleCts;
            _poolRecycleCts = new CancellationTokenSource();
            _poolSemaphore = new SemaphoreSlim(1, 1);
        }

        lock (_gate)
        {
            _poolExhaustionEnabled = false;
        }

        Interlocked.Exchange(ref _totalPoolWaits, 0);

        try
        {
            oldCts.Cancel();
        }
        finally
        {
            oldCts.Dispose();
        }

        return releasedWaiters;
    }

    public (long TotalRequests, long TotalErrors, long TotalPoolWaits, double ErrorRatePct, double P95LatencyMs, string? LastErrorType, DateTimeOffset? LastErrorAtUtc) GetMetricsSnapshot()
    {
        var total = Interlocked.Read(ref _totalRequests);
        var errors = Interlocked.Read(ref _totalErrors);
        var waits = Interlocked.Read(ref _totalPoolWaits);
        var errorRate = total > 0 ? Math.Round((errors * 100.0) / total, 2) : 0.0;

        lock (_gate)
        {
            double p95 = 0.0;
            if (_sampleCount > 0)
            {
                var copy = new double[_sampleCount];
                Array.Copy(_latencySamples, copy, _sampleCount);
                Array.Sort(copy);
                var idx = (int)Math.Ceiling(_sampleCount * 0.95) - 1;
                p95 = Math.Round(copy[Math.Clamp(idx, 0, _sampleCount - 1)], 2);
            }

            return (total, errors, waits, errorRate, p95, _lastErrorType, _lastErrorAtUtc);
        }
    }
}
