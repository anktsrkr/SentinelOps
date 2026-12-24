namespace SentinelOps.Host.Checkout;

public static class CheckoutFaultModes
{
    public const string None = "none";
    public const string BadDeploy = "bad-deploy";
    public const string CodeBug = "code-bug";
    public const string PoolExhaustion = "pool-exhaustion";

    public static bool IsValid(string? mode) =>
        string.Equals(mode, None, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(mode, BadDeploy, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(mode, CodeBug, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(mode, PoolExhaustion, StringComparison.OrdinalIgnoreCase);

    public static string Normalize(string mode) => mode.Trim().ToLowerInvariant();
}

public static class CheckoutReleases
{
    public const string ServiceName = "sentinelops-checkout";
    public const string KnownGood = "v2.3.7";
    public const string KnownGoodCommit = "v2.3.7-baseline";
    public const string BadRelease = "v2.3.8";
    public const string BadReleaseCommit = "v2.3.8-tax-v2";
}

public static class CheckoutFlagKeys
{
    public const string TaxRoundingV2 = "enable_tax_rounding_v2";
    public const string PromoV2 = "enable_promo_v2";
    public const string UnboundedCartSync = "enable_unbounded_cart_sync";
}

public sealed record DemoOrderRecord(
    string Id,
    string CustomerEmail,
    int AmountCents,
    string Currency,
    bool TaxExempt,
    string? PromoCode,
    string Status,
    string ReleaseVersion,
    string? TraceId,
    DateTimeOffset CreatedAt);

public sealed record FeatureFlagRecord(
    string FlagKey,
    bool Enabled,
    int RolloutPct,
    string Description,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public sealed record DeploymentRecord(
    string Id,
    string ServiceName,
    string ReleaseVersion,
    string CommitSha,
    string Status,
    string DeployedBy,
    string? RollbackFromId,
    string? Notes,
    DateTimeOffset DeployedAt);

public sealed record CheckoutSubmitRequest(
    string? CustomerEmail,
    int AmountCents,
    string? Currency = "EUR",
    bool TaxExempt = false,
    string? PromoCode = null);

public sealed record CheckoutSubmitResponse(
    string OrderId,
    string Status,
    int AmountCents,
    int DiscountCents,
    int TaxCents,
    int TotalCents,
    string Currency,
    string ReleaseVersion,
    string FaultMode,
    string? TraceId,
    DateTimeOffset CreatedAt);

public sealed record CheckoutStatusResponse(
    string Service,
    string ReleaseVersion,
    string FaultMode,
    IReadOnlyList<string> ActiveFaults,
    string StorageMode,
    bool StorageInitialized,
    long TotalRequests,
    long TotalErrors,
    long TotalPoolWaits,
    double ErrorRatePct,
    double P95LatencyMs,
    string? LastErrorType,
    DateTimeOffset? LastErrorAtUtc,
    IReadOnlyList<FeatureFlagRecord> Flags,
    DateTimeOffset TimestampUtc);

public sealed record RollbackRequest(
    string? TargetVersion = null,
    string? Reason = null,
    string? DeployedBy = null);

public sealed record DeployRequest(
    string ReleaseVersion,
    string? CommitSha = null,
    string? Notes = null,
    string? DeployedBy = null);

public sealed record SetFlagRequest(
    string FlagKey,
    bool Enabled,
    int? RolloutPct = null,
    string? UpdatedBy = null);

public sealed record PoolRecycleRequest(
    string? RequestedBy = null,
    string? Reason = null);

public sealed record InjectFaultRequest(
    string FaultMode,
    bool Enabled,
    string? ReleaseVersion = null);
