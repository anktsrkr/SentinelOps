using System.Diagnostics;
using SentinelOps.ServiceDefaults;

namespace SentinelOps.Host.Checkout;

public static class CheckoutEndpoints
{
    public static WebApplicationBuilder AddCheckoutHostServices(
        this WebApplicationBuilder builder,
        ICheckoutStore? storeOverride = null,
        CheckoutRuntimeState? stateOverride = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddSentinelOpsDefaults(
            CheckoutReleases.ServiceName,
            additionalActivitySources: [CheckoutTelemetry.TelemetryName],
            additionalMeters: [CheckoutTelemetry.TelemetryName]);

        builder.Services.AddSingleton(sp =>
            stateOverride ?? new CheckoutRuntimeState
            {
                PoolHoldDelayMs = Math.Clamp(builder.Configuration.GetValue("CHECKOUT_POOL_HOLD_MS", 250), 10, 2000)
            });

        builder.Services.AddSingleton(sp => new CheckoutOpsAuthOptions(builder.Configuration));

        if (storeOverride is not null)
        {
            builder.Services.AddSingleton(storeOverride);
        }
        else
        {
            builder.Services.AddSingleton<ICheckoutStore>(sp =>
            {
                var raw = builder.Configuration["NEON_DATABASE_URL"] ?? builder.Configuration.GetConnectionString("Default");
                if (string.IsNullOrWhiteSpace(raw))
                {
                    var logger = sp.GetRequiredService<ILogger<InMemoryCheckoutStore>>();
                    logger.LogWarning("NEON_DATABASE_URL not configured; using in-memory Checkout store.");
                    return new InMemoryCheckoutStore();
                }

                var maxPoolSize = builder.Configuration.GetValue("CHECKOUT_DB_MAX_POOL_SIZE", 10);
                var pgLogger = sp.GetRequiredService<ILogger<PostgresCheckoutStore>>();
                return new PostgresCheckoutStore(raw, maxPoolSize, pgLogger);
            });
        }

        return builder;
    }

    public static WebApplication MapCheckoutEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseMiddleware<CheckoutOpsAuthMiddleware>();
        app.MapSentinelOpsHealthEndpoints(includeDb: true, includeRedis: false);

        app.MapGet("/api/checkout/status", async (
            ICheckoutStore store,
            CheckoutRuntimeState state,
            CancellationToken ct) =>
        {
            var flags = await TryGetFlagsAsync(store, ct);
            var faultState = state.SnapshotFaultState();
            var metrics = state.GetMetricsSnapshot();

            return Results.Ok(new CheckoutStatusResponse(
                Service: CheckoutReleases.ServiceName,
                ReleaseVersion: faultState.ReleaseVersion,
                FaultMode: faultState.PrimaryFaultMode,
                ActiveFaults: faultState.ActiveFaults,
                StorageMode: store.StorageMode,
                StorageInitialized: store.IsInitialized,
                TotalRequests: metrics.TotalRequests,
                TotalErrors: metrics.TotalErrors,
                TotalPoolWaits: metrics.TotalPoolWaits,
                ErrorRatePct: metrics.ErrorRatePct,
                P95LatencyMs: metrics.P95LatencyMs,
                LastErrorType: metrics.LastErrorType,
                LastErrorAtUtc: metrics.LastErrorAtUtc,
                Flags: flags,
                TimestampUtc: DateTimeOffset.UtcNow));
        });

        app.MapGet("/api/orders", async (ICheckoutStore store, int? limit, CancellationToken ct) =>
        {
            var orders = await store.GetRecentOrdersAsync(limit ?? 20, ct);
            return Results.Ok(orders);
        });

        app.MapGet("/api/flags", async (ICheckoutStore store, CancellationToken ct) =>
        {
            var flags = await store.GetFlagsAsync(ct);
            return Results.Ok(flags);
        });

        app.MapGet("/api/deployments", async (ICheckoutStore store, int? limit, CancellationToken ct) =>
        {
            var deployments = await store.GetDeploymentsAsync(limit ?? 20, ct);
            return Results.Ok(deployments);
        });

        app.MapPost("/api/checkout/submit", async (
            CheckoutSubmitRequest request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Submit");

            if (request.AmountCents <= 0)
            {
                return Results.BadRequest(new { error = "amountCents must be greater than zero." });
            }

            var email = string.IsNullOrWhiteSpace(request.CustomerEmail) ? "guest@sentinelops.demo" : request.CustomerEmail.Trim();
            var currency = string.IsNullOrWhiteSpace(request.Currency) ? "EUR" : request.Currency.Trim().ToUpperInvariant();
            var orderId = $"ord_{Guid.NewGuid():N}"[..16];
            var createdAt = DateTimeOffset.UtcNow;

            var faultState = state.SnapshotFaultState();
            var flags = await TryGetFlagsAsync(store, ct);
            var taxFlagOn = IsFlagEnabled(flags, CheckoutFlagKeys.TaxRoundingV2);
            var promoFlagOn = IsFlagEnabled(flags, CheckoutFlagKeys.PromoV2);
            var poolFlagOn = IsFlagEnabled(flags, CheckoutFlagKeys.UnboundedCartSync);

            var useTaxV2 = faultState.BadDeploy || taxFlagOn || string.Equals(faultState.ReleaseVersion, CheckoutReleases.BadRelease, StringComparison.OrdinalIgnoreCase);
            var usePromoV2 = faultState.CodeBug || promoFlagOn;
            var simulatePoolExhaustion = faultState.PoolExhaustion || poolFlagOn;

            var effectiveFaultMode = faultState.PrimaryFaultMode;
            if (effectiveFaultMode == CheckoutFaultModes.None)
            {
                if (useTaxV2) effectiveFaultMode = CheckoutFaultModes.BadDeploy;
                else if (usePromoV2) effectiveFaultMode = CheckoutFaultModes.CodeBug;
                else if (simulatePoolExhaustion) effectiveFaultMode = CheckoutFaultModes.PoolExhaustion;
            }

            using var activity = CheckoutTelemetry.Source.StartActivity("checkout.submit", ActivityKind.Server);
            var traceId = Activity.Current?.TraceId.ToString();
            activity?.SetTag("checkout.order_id", orderId);
            activity?.SetTag("checkout.release_version", faultState.ReleaseVersion);
            activity?.SetTag("checkout.fault_mode", effectiveFaultMode);
            activity?.SetTag("checkout.tax_exempt", request.TaxExempt);
            activity?.SetTag("checkout.promo_code", request.PromoCode ?? "none");

            var sw = Stopwatch.StartNew();
            try
            {
                if (simulatePoolExhaustion)
                {
                    CheckoutTelemetry.RecordPoolWait(faultState.ReleaseVersion, effectiveFaultMode);
                    logger.LogWarning(
                        "Checkout pool wait contention detected on release {ReleaseVersion} (fault={FaultMode}, activeWaiters={ActiveWaiters}, traceId={TraceId}).",
                        faultState.ReleaseVersion, effectiveFaultMode, state.ActivePoolWaiters + 1, traceId);
                    await state.AcquireSimulatedPoolContentionAsync(ct);
                }

                var discountCents = PromoEvaluator.ComputeDiscountCents(request.AmountCents, request.PromoCode, usePromoV2);
                var taxableCents = Math.Max(0, request.AmountCents - discountCents);
                var taxCents = TaxCalculator.CalculateTaxCents(taxableCents, TaxCalculator.DefaultTaxRate, request.TaxExempt, useTaxV2);
                var totalCents = taxableCents + taxCents;

                var order = new DemoOrderRecord(
                    Id: orderId,
                    CustomerEmail: email,
                    AmountCents: totalCents,
                    Currency: currency,
                    TaxExempt: request.TaxExempt,
                    PromoCode: string.IsNullOrWhiteSpace(request.PromoCode) ? null : request.PromoCode.Trim().ToUpperInvariant(),
                    Status: "completed",
                    ReleaseVersion: faultState.ReleaseVersion,
                    TraceId: traceId,
                    CreatedAt: createdAt);

                await store.InsertOrderAsync(order, ct);
                sw.Stop();

                var elapsedMs = sw.Elapsed.TotalMilliseconds;
                state.RecordOutcome(elapsedMs);
                CheckoutTelemetry.RecordRequest(faultState.ReleaseVersion, effectiveFaultMode, StatusCodes.Status200OK, "ok", elapsedMs);

                return Results.Ok(new CheckoutSubmitResponse(
                    OrderId: orderId,
                    Status: "completed",
                    AmountCents: request.AmountCents,
                    DiscountCents: discountCents,
                    TaxCents: taxCents,
                    TotalCents: totalCents,
                    Currency: currency,
                    ReleaseVersion: faultState.ReleaseVersion,
                    FaultMode: effectiveFaultMode,
                    TraceId: traceId,
                    CreatedAt: createdAt));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                sw.Stop();
                var elapsedMs = sw.Elapsed.TotalMilliseconds;
                var exType = ex.GetType().Name;

                activity?.SetStatus(ActivityStatusCode.Error, exType);
                activity?.SetTag("error.type", exType);
                activity?.SetTag("error.message", ex.Message);

                logger.LogError(
                    ex,
                    "Checkout submit failed with {ExceptionType} on release {ReleaseVersion} (fault={FaultMode}, taxExempt={TaxExempt}, promo={PromoCode}, traceId={TraceId}).",
                    exType, faultState.ReleaseVersion, effectiveFaultMode, request.TaxExempt, request.PromoCode ?? "none", traceId);

                state.RecordOutcome(elapsedMs, exType);
                CheckoutTelemetry.RecordRequest(faultState.ReleaseVersion, effectiveFaultMode, StatusCodes.Status500InternalServerError, "error", elapsedMs);
                CheckoutTelemetry.RecordError(faultState.ReleaseVersion, effectiveFaultMode, exType);

                try
                {
                    await store.InsertOrderAsync(new DemoOrderRecord(
                        Id: orderId,
                        CustomerEmail: email,
                        AmountCents: request.AmountCents,
                        Currency: currency,
                        TaxExempt: request.TaxExempt,
                        PromoCode: string.IsNullOrWhiteSpace(request.PromoCode) ? null : request.PromoCode.Trim().ToUpperInvariant(),
                        Status: "failed",
                        ReleaseVersion: faultState.ReleaseVersion,
                        TraceId: traceId,
                        CreatedAt: createdAt), CancellationToken.None);
                }
                catch (Exception persistEx)
                {
                    logger.LogWarning("Could not persist failed order {OrderId}: {ErrorType}", orderId, persistEx.GetType().Name);
                }

                return Results.Json(new
                {
                    orderId,
                    status = "failed",
                    exceptionType = exType,
                    error = "Checkout transaction failed.",
                    releaseVersion = faultState.ReleaseVersion,
                    faultMode = effectiveFaultMode,
                    traceId
                }, statusCode: StatusCodes.Status500InternalServerError);
            }
        });

        app.MapPost("/ops/deployments/rollback", async (
            RollbackRequest? request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Ops");
            var targetVersion = string.IsNullOrWhiteSpace(request?.TargetVersion)
                ? CheckoutReleases.KnownGood
                : request.TargetVersion.Trim();
            var actor = string.IsNullOrWhiteSpace(request?.DeployedBy) ? "sentinelops-ops" : request.DeployedBy.Trim();
            var previousVersion = state.ReleaseVersion;

            var deployments = await store.GetDeploymentsAsync(5, ct);
            var previousActive = deployments.FirstOrDefault(d => string.Equals(d.Status, "Active", StringComparison.OrdinalIgnoreCase));

            var record = new DeploymentRecord(
                Id: $"dep-{Guid.NewGuid():N}"[..16],
                ServiceName: CheckoutReleases.ServiceName,
                ReleaseVersion: targetVersion,
                CommitSha: string.Equals(targetVersion, CheckoutReleases.KnownGood, StringComparison.OrdinalIgnoreCase)
                    ? CheckoutReleases.KnownGoodCommit
                    : $"{targetVersion}-rollback",
                Status: "Active",
                DeployedBy: actor,
                RollbackFromId: previousActive?.Id,
                Notes: request?.Reason ?? $"Rolled back from {previousVersion} to {targetVersion}.",
                DeployedAt: DateTimeOffset.UtcNow);

            await store.RecordDeploymentAsync(record, previousStatus: "RolledBack", ct);
            state.SetReleaseVersion(targetVersion, badDeployEnabled: false);

            if (string.Equals(targetVersion, CheckoutReleases.KnownGood, StringComparison.OrdinalIgnoreCase))
            {
                await store.UpsertFlagAsync(CheckoutFlagKeys.TaxRoundingV2, false, 100, actor, ct);
            }

            logger.LogInformation("Rolled back checkout release from {PreviousVersion} to {TargetVersion} by {Actor}.", previousVersion, targetVersion, actor);

            return Results.Ok(new
            {
                status = "rolled_back",
                previousVersion,
                releaseVersion = targetVersion,
                badDeployEnabled = state.BadDeployEnabled,
                deployment = record
            });
        });

        app.MapPost("/ops/deployments/deploy", async (
            DeployRequest request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.ReleaseVersion))
            {
                return Results.BadRequest(new { error = "releaseVersion is required." });
            }

            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Ops");
            var version = request.ReleaseVersion.Trim();
            var actor = string.IsNullOrWhiteSpace(request.DeployedBy) ? "sentinelops-ops" : request.DeployedBy.Trim();
            var previousVersion = state.ReleaseVersion;

            var record = new DeploymentRecord(
                Id: $"dep-{Guid.NewGuid():N}"[..16],
                ServiceName: CheckoutReleases.ServiceName,
                ReleaseVersion: version,
                CommitSha: string.IsNullOrWhiteSpace(request.CommitSha) ? $"{version}-manual" : request.CommitSha.Trim(),
                Status: "Active",
                DeployedBy: actor,
                RollbackFromId: null,
                Notes: request.Notes ?? $"Deployed {version}.",
                DeployedAt: DateTimeOffset.UtcNow);

            await store.RecordDeploymentAsync(record, previousStatus: "Superseded", ct);
            var isBadRelease = string.Equals(version, CheckoutReleases.BadRelease, StringComparison.OrdinalIgnoreCase);
            state.SetReleaseVersion(version, badDeployEnabled: isBadRelease);

            logger.LogInformation("Deployed checkout release {ReleaseVersion} (previous={PreviousVersion}) by {Actor}.", version, previousVersion, actor);

            return Results.Ok(new
            {
                status = "deployed",
                previousVersion,
                releaseVersion = version,
                badDeployEnabled = state.BadDeployEnabled,
                deployment = record
            });
        });

        app.MapPost("/ops/flags", async (
            SetFlagRequest request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.FlagKey))
            {
                return Results.BadRequest(new { error = "flagKey is required." });
            }

            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Ops");
            var key = request.FlagKey.Trim();
            var actor = string.IsNullOrWhiteSpace(request.UpdatedBy) ? "sentinelops-ops" : request.UpdatedBy.Trim();
            var pct = Math.Clamp(request.RolloutPct ?? 100, 0, 100);

            var updated = await store.UpsertFlagAsync(key, request.Enabled, pct, actor, ct);
            if (!request.Enabled)
            {
                state.ClearFaultForFlag(key);
            }

            logger.LogInformation("Updated feature flag {FlagKey} enabled={Enabled} rolloutPct={RolloutPct} by {Actor}.", key, request.Enabled, pct, actor);
            return Results.Ok(updated);
        });

        app.MapPost("/ops/pool/recycle", async (
            PoolRecycleRequest? request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Ops");
            var actor = string.IsNullOrWhiteSpace(request?.RequestedBy) ? "sentinelops-ops" : request.RequestedBy.Trim();
            var released = state.RecyclePool();
            await store.UpsertFlagAsync(CheckoutFlagKeys.UnboundedCartSync, false, 100, actor, ct);

            logger.LogInformation("Recycled checkout pool by {Actor}; released {ReleasedWaiters} waiter(s). Reason={Reason}", actor, released, request?.Reason ?? "manual");

            return Results.Ok(new
            {
                status = "recycled",
                releasedWaiters = released,
                poolExhaustionEnabled = state.PoolExhaustionEnabled,
                recycledBy = actor,
                timestampUtc = DateTimeOffset.UtcNow
            });
        });

        app.MapPost("/ops/faults/inject", async (
            InjectFaultRequest request,
            ICheckoutStore store,
            CheckoutRuntimeState state,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            if (!CheckoutFaultModes.IsValid(request.FaultMode))
            {
                return Results.BadRequest(new
                {
                    error = "faultMode must be one of: bad-deploy, code-bug, pool-exhaustion, none."
                });
            }

            var logger = loggerFactory.CreateLogger("SentinelOps.Host.Checkout.Ops");
            var normalized = CheckoutFaultModes.Normalize(request.FaultMode);
            state.SetFault(normalized, request.Enabled, request.ReleaseVersion);

            if (normalized == CheckoutFaultModes.BadDeploy)
            {
                if (!request.Enabled)
                {
                    state.SetReleaseVersion(request.ReleaseVersion ?? CheckoutReleases.KnownGood, badDeployEnabled: false);
                }
                await store.UpsertFlagAsync(CheckoutFlagKeys.TaxRoundingV2, request.Enabled, 100, "fault-injector", ct);
            }
            else if (normalized == CheckoutFaultModes.CodeBug)
            {
                await store.UpsertFlagAsync(CheckoutFlagKeys.PromoV2, request.Enabled, 100, "fault-injector", ct);
            }
            else if (normalized == CheckoutFaultModes.PoolExhaustion)
            {
                await store.UpsertFlagAsync(CheckoutFlagKeys.UnboundedCartSync, request.Enabled, 100, "fault-injector", ct);
            }
            else if (normalized == CheckoutFaultModes.None)
            {
                state.SetReleaseVersion(CheckoutReleases.KnownGood, badDeployEnabled: false);
                await store.UpsertFlagAsync(CheckoutFlagKeys.TaxRoundingV2, false, 100, "fault-injector", ct);
                await store.UpsertFlagAsync(CheckoutFlagKeys.PromoV2, false, 100, "fault-injector", ct);
                await store.UpsertFlagAsync(CheckoutFlagKeys.UnboundedCartSync, false, 100, "fault-injector", ct);
            }

            var snapshot = state.SnapshotFaultState();
            logger.LogWarning(
                "Fault injection updated: mode={FaultMode}, enabled={Enabled}, releaseVersion={ReleaseVersion}, activeFaults={ActiveFaults}.",
                normalized, request.Enabled, snapshot.ReleaseVersion, string.Join(",", snapshot.ActiveFaults));

            return Results.Ok(new
            {
                faultMode = snapshot.PrimaryFaultMode,
                activeFaults = snapshot.ActiveFaults,
                releaseVersion = snapshot.ReleaseVersion,
                updatedAtUtc = DateTimeOffset.UtcNow
            });
        });

        return app;
    }

    public static async Task InitializeCheckoutStorageOnStartupAsync(this WebApplication app)
    {
        var store = app.Services.GetRequiredService<ICheckoutStore>();
        var state = app.Services.GetRequiredService<CheckoutRuntimeState>();
        var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("SentinelOps.Host.Checkout.Startup");
        var configuration = app.Services.GetRequiredService<IConfiguration>();
        var rawConn = configuration["NEON_DATABASE_URL"] ?? configuration.GetConnectionString("Default");

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await store.InitializeAsync(cts.Token);

            var activeVersion = await store.GetActiveReleaseVersionAsync(cts.Token);
            if (!string.IsNullOrWhiteSpace(activeVersion))
            {
                state.SetReleaseVersion(
                    activeVersion,
                    badDeployEnabled: string.Equals(activeVersion, CheckoutReleases.BadRelease, StringComparison.OrdinalIgnoreCase));
            }
        }
        catch (Exception ex)
        {
            var safeMessage = PostgresConnectionStringParser.RedactError(ex, rawConn);
            logger.LogError("Startup storage initialization failed ({ErrorType}): {Error}", ex.GetType().Name, safeMessage);
        }
    }

    private static async Task<IReadOnlyList<FeatureFlagRecord>> TryGetFlagsAsync(ICheckoutStore store, CancellationToken ct)
    {
        try
        {
            return await store.GetFlagsAsync(ct);
        }
        catch
        {
            return [];
        }
    }

    private static bool IsFlagEnabled(IReadOnlyList<FeatureFlagRecord> flags, string key) =>
        flags.Any(f => string.Equals(f.FlagKey, key, StringComparison.OrdinalIgnoreCase) && f.Enabled);
}
