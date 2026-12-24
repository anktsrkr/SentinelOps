using Npgsql;
using SentinelOps.ServiceDefaults;
using SentinelOps.Storage;

namespace SentinelOps.Host.Checkout;

public interface ICheckoutStore
{
    string StorageMode { get; }
    bool IsInitialized { get; }
    Task InitializeAsync(CancellationToken cancellationToken = default);
    Task InsertOrderAsync(DemoOrderRecord order, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DemoOrderRecord>> GetRecentOrdersAsync(int limit, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<FeatureFlagRecord>> GetFlagsAsync(CancellationToken cancellationToken = default);
    Task<FeatureFlagRecord> UpsertFlagAsync(string flagKey, bool enabled, int rolloutPct, string updatedBy, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DeploymentRecord>> GetDeploymentsAsync(int limit, CancellationToken cancellationToken = default);
    Task<DeploymentRecord> RecordDeploymentAsync(DeploymentRecord deployment, string previousStatus, CancellationToken cancellationToken = default);
    Task<string?> GetActiveReleaseVersionAsync(CancellationToken cancellationToken = default);
}

public static class CheckoutBaselineSeed
{
    public static IReadOnlyList<FeatureFlagRecord> DefaultFlags(DateTimeOffset now) =>
    [
        new(CheckoutFlagKeys.TaxRoundingV2, false, 100, "Tax rounding v2 calculation path (known bad on tax-exempt orders in v2.3.8).", "system", now),
        new(CheckoutFlagKeys.PromoV2, false, 100, "Promo evaluator v2 (null metadata defect on legacy coupons).", "system", now),
        new(CheckoutFlagKeys.UnboundedCartSync, false, 100, "Unbounded cart sync simulating checkout DB pool exhaustion.", "system", now)
    ];

    public static DeploymentRecord BaselineDeployment(DateTimeOffset now) =>
        new(
            Id: "dep-v2.3.7-baseline",
            ServiceName: CheckoutReleases.ServiceName,
            ReleaseVersion: CheckoutReleases.KnownGood,
            CommitSha: CheckoutReleases.KnownGoodCommit,
            Status: "Active",
            DeployedBy: "system",
            RollbackFromId: null,
            Notes: "Baseline known-good checkout release seeded during Phase 3 startup.",
            DeployedAt: now);
}

public sealed class InMemoryCheckoutStore : ICheckoutStore
{
    private readonly object _gate = new();
    private readonly List<DemoOrderRecord> _orders = [];
    private readonly Dictionary<string, FeatureFlagRecord> _flags = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<DeploymentRecord> _deployments = [];

    public string StorageMode => "in-memory";
    public bool IsInitialized { get; private set; }

    public InMemoryCheckoutStore()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var flag in CheckoutBaselineSeed.DefaultFlags(now))
        {
            _flags[flag.FlagKey] = flag;
        }
        _deployments.Add(CheckoutBaselineSeed.BaselineDeployment(now));
        IsInitialized = true;
    }

    public Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        IsInitialized = true;
        return Task.CompletedTask;
    }

    public Task InsertOrderAsync(DemoOrderRecord order, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            _orders.Insert(0, order);
            if (_orders.Count > 500)
            {
                _orders.RemoveRange(500, _orders.Count - 500);
            }
        }
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<DemoOrderRecord>> GetRecentOrdersAsync(int limit, CancellationToken cancellationToken = default)
    {
        var capped = Math.Clamp(limit, 1, 200);
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<DemoOrderRecord>>(_orders.Take(capped).ToArray());
        }
    }

    public Task<IReadOnlyList<FeatureFlagRecord>> GetFlagsAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<FeatureFlagRecord>>(
                _flags.Values.OrderBy(f => f.FlagKey, StringComparer.OrdinalIgnoreCase).ToArray());
        }
    }

    public Task<FeatureFlagRecord> UpsertFlagAsync(string flagKey, bool enabled, int rolloutPct, string updatedBy, CancellationToken cancellationToken = default)
    {
        var pct = Math.Clamp(rolloutPct, 0, 100);
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            var description = _flags.TryGetValue(flagKey, out var existing) ? existing.Description : string.Empty;
            var updated = new FeatureFlagRecord(flagKey, enabled, pct, description, updatedBy, now);
            _flags[flagKey] = updated;
            return Task.FromResult(updated);
        }
    }

    public Task<IReadOnlyList<DeploymentRecord>> GetDeploymentsAsync(int limit, CancellationToken cancellationToken = default)
    {
        var capped = Math.Clamp(limit, 1, 100);
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<DeploymentRecord>>(_deployments.Take(capped).ToArray());
        }
    }

    public Task<DeploymentRecord> RecordDeploymentAsync(DeploymentRecord deployment, string previousStatus, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            for (var i = 0; i < _deployments.Count; i++)
            {
                if (string.Equals(_deployments[i].ServiceName, deployment.ServiceName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(_deployments[i].Status, "Active", StringComparison.OrdinalIgnoreCase))
                {
                    _deployments[i] = _deployments[i] with { Status = previousStatus };
                }
            }
            _deployments.Insert(0, deployment);
            return Task.FromResult(deployment);
        }
    }

    public Task<string?> GetActiveReleaseVersionAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            var active = _deployments.FirstOrDefault(d =>
                string.Equals(d.ServiceName, CheckoutReleases.ServiceName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(d.Status, "Active", StringComparison.OrdinalIgnoreCase));
            return Task.FromResult(active?.ReleaseVersion);
        }
    }
}

public sealed class PostgresCheckoutStore : ICheckoutStore
{
    private readonly PostgresConnectionFactory _connectionFactory;
    private readonly SqlMigrationRunner _migrationRunner = new();
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private readonly ILogger<PostgresCheckoutStore> _logger;
    private volatile bool _initialized;

    public PostgresCheckoutStore(string rawConnectionString, int maxPoolSize, ILogger<PostgresCheckoutStore> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawConnectionString);
        _logger = logger;

        var normalized = PostgresConnectionStringParser.ToNpgsqlConnectionString(rawConnectionString, defaultTimeoutSeconds: 8);
        var builder = new NpgsqlConnectionStringBuilder(normalized)
        {
            MaxPoolSize = Math.Clamp(maxPoolSize, 1, 20),
            MinPoolSize = 0,
            ConnectionIdleLifetime = 60
        };
        _connectionFactory = new PostgresConnectionFactory(builder.ConnectionString, defaultTimeoutSeconds: 8);
    }

    public string StorageMode => "postgres";
    public bool IsInitialized => _initialized;

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        if (_initialized)
        {
            return;
        }

        await _initLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_initialized)
            {
                return;
            }

            var applied = await _migrationRunner.ApplyAsync(_connectionFactory, cancellationToken).ConfigureAwait(false);
            if (applied.Count > 0)
            {
                _logger.LogInformation("Applied {Count} database migration(s): {Migrations}", applied.Count, string.Join(", ", applied));
            }

            await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await SeedBaselineRowsAsync(conn, cancellationToken).ConfigureAwait(false);

            _initialized = true;
            _logger.LogInformation("Checkout Postgres storage initialized and baseline seed verified.");
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task InsertOrderAsync(DemoOrderRecord order, CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            INSERT INTO demo_orders (
                id, customer_email, amount_cents, currency, tax_exempt,
                promo_code, status, release_version, trace_id, created_at
            )
            VALUES (
                @id, @email, @amount, @currency, @tax_exempt,
                @promo_code, @status, @release_version, @trace_id, @created_at
            );
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("id", order.Id);
        cmd.Parameters.AddWithValue("email", order.CustomerEmail);
        cmd.Parameters.AddWithValue("amount", order.AmountCents);
        cmd.Parameters.AddWithValue("currency", order.Currency);
        cmd.Parameters.AddWithValue("tax_exempt", order.TaxExempt);
        cmd.Parameters.AddWithValue("promo_code", (object?)order.PromoCode ?? DBNull.Value);
        cmd.Parameters.AddWithValue("status", order.Status);
        cmd.Parameters.AddWithValue("release_version", order.ReleaseVersion);
        cmd.Parameters.AddWithValue("trace_id", (object?)order.TraceId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("created_at", order.CreatedAt.UtcDateTime);
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<DemoOrderRecord>> GetRecentOrdersAsync(int limit, CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        var capped = Math.Clamp(limit, 1, 200);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            SELECT id, customer_email, amount_cents, currency, tax_exempt,
                   promo_code, status, release_version, trace_id, created_at
            FROM demo_orders
            ORDER BY created_at DESC
            LIMIT @limit;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", capped);

        var items = new List<DemoOrderRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new DemoOrderRecord(
                Id: reader.GetString(0),
                CustomerEmail: reader.GetString(1),
                AmountCents: reader.GetInt32(2),
                Currency: reader.GetString(3),
                TaxExempt: reader.GetBoolean(4),
                PromoCode: reader.IsDBNull(5) ? null : reader.GetString(5),
                Status: reader.GetString(6),
                ReleaseVersion: reader.GetString(7),
                TraceId: reader.IsDBNull(8) ? null : reader.GetString(8),
                CreatedAt: reader.GetFieldValue<DateTimeOffset>(9)));
        }

        return items;
    }

    public async Task<IReadOnlyList<FeatureFlagRecord>> GetFlagsAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            SELECT flag_key, enabled, rollout_pct, description, updated_by, updated_at
            FROM feature_flags
            ORDER BY flag_key ASC;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);

        var flags = new List<FeatureFlagRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            flags.Add(new FeatureFlagRecord(
                FlagKey: reader.GetString(0),
                Enabled: reader.GetBoolean(1),
                RolloutPct: reader.GetInt16(2),
                Description: reader.GetString(3),
                UpdatedBy: reader.GetString(4),
                UpdatedAt: reader.GetFieldValue<DateTimeOffset>(5)));
        }

        return flags;
    }

    public async Task<FeatureFlagRecord> UpsertFlagAsync(string flagKey, bool enabled, int rolloutPct, string updatedBy, CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        var pct = (short)Math.Clamp(rolloutPct, 0, 100);
        var now = DateTimeOffset.UtcNow;

        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            INSERT INTO feature_flags (flag_key, enabled, rollout_pct, description, updated_by, updated_at)
            VALUES (@flag_key, @enabled, @rollout_pct, '', @updated_by, @updated_at)
            ON CONFLICT (flag_key) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                rollout_pct = EXCLUDED.rollout_pct,
                updated_by = EXCLUDED.updated_by,
                updated_at = EXCLUDED.updated_at
            RETURNING flag_key, enabled, rollout_pct, description, updated_by, updated_at;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("flag_key", flagKey);
        cmd.Parameters.AddWithValue("enabled", enabled);
        cmd.Parameters.AddWithValue("rollout_pct", pct);
        cmd.Parameters.AddWithValue("updated_by", updatedBy);
        cmd.Parameters.AddWithValue("updated_at", now.UtcDateTime);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        return new FeatureFlagRecord(
            FlagKey: reader.GetString(0),
            Enabled: reader.GetBoolean(1),
            RolloutPct: reader.GetInt16(2),
            Description: reader.GetString(3),
            UpdatedBy: reader.GetString(4),
            UpdatedAt: reader.GetFieldValue<DateTimeOffset>(5));
    }

    public async Task<IReadOnlyList<DeploymentRecord>> GetDeploymentsAsync(int limit, CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        var capped = Math.Clamp(limit, 1, 100);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            SELECT id, service_name, release_version, commit_sha, status,
                   deployed_by, rollback_from_id, notes, deployed_at
            FROM deployment_history
            ORDER BY deployed_at DESC
            LIMIT @limit;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", capped);

        var items = new List<DeploymentRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new DeploymentRecord(
                Id: reader.GetString(0),
                ServiceName: reader.GetString(1),
                ReleaseVersion: reader.GetString(2),
                CommitSha: reader.GetString(3),
                Status: reader.GetString(4),
                DeployedBy: reader.GetString(5),
                RollbackFromId: reader.IsDBNull(6) ? null : reader.GetString(6),
                Notes: reader.IsDBNull(7) ? null : reader.GetString(7),
                DeployedAt: reader.GetFieldValue<DateTimeOffset>(8)));
        }

        return items;
    }

    public async Task<DeploymentRecord> RecordDeploymentAsync(DeploymentRecord deployment, string previousStatus, CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            const string updatePrevSql = """
                UPDATE deployment_history
                SET status = @prev_status
                WHERE service_name = @service_name AND status = 'Active';
                """;
            await using (var updateCmd = new NpgsqlCommand(updatePrevSql, conn, tx))
            {
                updateCmd.Parameters.AddWithValue("prev_status", previousStatus);
                updateCmd.Parameters.AddWithValue("service_name", deployment.ServiceName);
                await updateCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            const string insertSql = """
                INSERT INTO deployment_history (
                    id, service_name, release_version, commit_sha, status,
                    deployed_by, rollback_from_id, notes, deployed_at
                )
                VALUES (
                    @id, @service_name, @release_version, @commit_sha, @status,
                    @deployed_by, @rollback_from_id, @notes, @deployed_at
                );
                """;
            await using (var insertCmd = new NpgsqlCommand(insertSql, conn, tx))
            {
                insertCmd.Parameters.AddWithValue("id", deployment.Id);
                insertCmd.Parameters.AddWithValue("service_name", deployment.ServiceName);
                insertCmd.Parameters.AddWithValue("release_version", deployment.ReleaseVersion);
                insertCmd.Parameters.AddWithValue("commit_sha", deployment.CommitSha);
                insertCmd.Parameters.AddWithValue("status", deployment.Status);
                insertCmd.Parameters.AddWithValue("deployed_by", deployment.DeployedBy);
                insertCmd.Parameters.AddWithValue("rollback_from_id", (object?)deployment.RollbackFromId ?? DBNull.Value);
                insertCmd.Parameters.AddWithValue("notes", (object?)deployment.Notes ?? DBNull.Value);
                insertCmd.Parameters.AddWithValue("deployed_at", deployment.DeployedAt.UtcDateTime);
                await insertCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
            return deployment;
        }
        catch
        {
            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<string?> GetActiveReleaseVersionAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        await using var conn = await _connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        const string sql = """
            SELECT release_version
            FROM deployment_history
            WHERE service_name = @service_name AND status = 'Active'
            ORDER BY deployed_at DESC
            LIMIT 1;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("service_name", CheckoutReleases.ServiceName);
        var result = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        return result as string;
    }

    private Task EnsureInitializedAsync(CancellationToken cancellationToken) =>
        _initialized ? Task.CompletedTask : InitializeAsync(cancellationToken);

    private static async Task SeedBaselineRowsAsync(NpgsqlConnection conn, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;

        const string flagSql = """
            INSERT INTO feature_flags (flag_key, enabled, rollout_pct, description, updated_by, updated_at)
            VALUES (@flag_key, @enabled, @rollout_pct, @description, @updated_by, @updated_at)
            ON CONFLICT (flag_key) DO NOTHING;
            """;
        foreach (var flag in CheckoutBaselineSeed.DefaultFlags(now))
        {
            await using var cmd = new NpgsqlCommand(flagSql, conn);
            cmd.Parameters.AddWithValue("flag_key", flag.FlagKey);
            cmd.Parameters.AddWithValue("enabled", flag.Enabled);
            cmd.Parameters.AddWithValue("rollout_pct", (short)flag.RolloutPct);
            cmd.Parameters.AddWithValue("description", flag.Description);
            cmd.Parameters.AddWithValue("updated_by", flag.UpdatedBy);
            cmd.Parameters.AddWithValue("updated_at", flag.UpdatedAt.UtcDateTime);
            await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        const string countDeploySql = "SELECT COUNT(*) FROM deployment_history WHERE service_name = @service_name;";
        await using var countCmd = new NpgsqlCommand(countDeploySql, conn);
        countCmd.Parameters.AddWithValue("service_name", CheckoutReleases.ServiceName);
        var count = Convert.ToInt64(await countCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));
        if (count == 0)
        {
            var baseline = CheckoutBaselineSeed.BaselineDeployment(now);
            const string insertDeploySql = """
                INSERT INTO deployment_history (
                    id, service_name, release_version, commit_sha, status,
                    deployed_by, rollback_from_id, notes, deployed_at
                )
                VALUES (
                    @id, @service_name, @release_version, @commit_sha, @status,
                    @deployed_by, @rollback_from_id, @notes, @deployed_at
                )
                ON CONFLICT (id) DO NOTHING;
                """;
            await using var insertCmd = new NpgsqlCommand(insertDeploySql, conn);
            insertCmd.Parameters.AddWithValue("id", baseline.Id);
            insertCmd.Parameters.AddWithValue("service_name", baseline.ServiceName);
            insertCmd.Parameters.AddWithValue("release_version", baseline.ReleaseVersion);
            insertCmd.Parameters.AddWithValue("commit_sha", baseline.CommitSha);
            insertCmd.Parameters.AddWithValue("status", baseline.Status);
            insertCmd.Parameters.AddWithValue("deployed_by", baseline.DeployedBy);
            insertCmd.Parameters.AddWithValue("rollback_from_id", DBNull.Value);
            insertCmd.Parameters.AddWithValue("notes", baseline.Notes ?? string.Empty);
            insertCmd.Parameters.AddWithValue("deployed_at", baseline.DeployedAt.UtcDateTime);
            await insertCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
