using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace SentinelOps.Host.Checkout;

public static class CheckoutTelemetry
{
    public const string TelemetryName = "SentinelOps.Checkout";

    public static readonly ActivitySource Source = new(TelemetryName, "1.0.0");
    public static readonly Meter Meter = new(TelemetryName, "1.0.0");

    public static readonly Counter<long> RequestsTotal = Meter.CreateCounter<long>(
        "checkout_requests_total",
        unit: "{request}",
        description: "Total checkout submit requests processed.");

    public static readonly Counter<long> ErrorsTotal = Meter.CreateCounter<long>(
        "checkout_errors_total",
        unit: "{error}",
        description: "Total checkout submit errors by exception type.");

    public static readonly Histogram<double> DurationMs = Meter.CreateHistogram<double>(
        "checkout_duration_ms",
        unit: "ms",
        description: "Checkout submit request latency in milliseconds.");

    public static readonly Counter<long> PoolWaitCount = Meter.CreateCounter<long>(
        "checkout_pool_wait_count",
        unit: "{wait}",
        description: "Count of requests contending on the checkout connection pool semaphore.");

    public static void RecordRequest(
        string releaseVersion,
        string faultMode,
        int statusCode,
        string outcome,
        double durationMs)
    {
        var requestTags = new TagList
        {
            { "release_version", releaseVersion },
            { "fault_mode", faultMode },
            { "status_code", statusCode.ToString() },
            { "outcome", outcome }
        };
        RequestsTotal.Add(1, requestTags);

        var durationTags = new TagList
        {
            { "release_version", releaseVersion },
            { "fault_mode", faultMode },
            { "status_code", statusCode.ToString() }
        };
        DurationMs.Record(durationMs, durationTags);
    }

    public static void RecordError(string releaseVersion, string faultMode, string exceptionType)
    {
        var tags = new TagList
        {
            { "release_version", releaseVersion },
            { "fault_mode", faultMode },
            { "exception_type", exceptionType }
        };
        ErrorsTotal.Add(1, tags);
    }

    public static void RecordPoolWait(string releaseVersion, string faultMode)
    {
        var tags = new TagList
        {
            { "release_version", releaseVersion },
            { "fault_mode", faultMode }
        };
        PoolWaitCount.Add(1, tags);
    }
}
