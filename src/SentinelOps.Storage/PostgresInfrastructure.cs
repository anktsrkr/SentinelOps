using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Npgsql;
using SentinelOps.ServiceDefaults;

namespace SentinelOps.Storage;

/// <summary>
/// Creates Npgsql connections from either a Neon <c>postgresql://...</c> URI or an ADO.NET connection string
/// using <see cref="PostgresConnectionStringParser"/>.
/// </summary>
public sealed class PostgresConnectionFactory
{
    public PostgresConnectionFactory(string rawConnectionString, int defaultTimeoutSeconds = 10)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawConnectionString);
        ConnectionString = PostgresConnectionStringParser.ToNpgsqlConnectionString(rawConnectionString, defaultTimeoutSeconds);
    }

    public string ConnectionString { get; }

    public async Task<NpgsqlConnection> OpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        var connection = new NpgsqlConnection(ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}

public sealed record EmbeddedSqlMigration(string Id, string Sql, string Sha256);

/// <summary>
/// Lightweight idempotent SQL migration runner (no EF Core runtime overhead on 256 MB RAM IIS).
/// </summary>
public sealed class SqlMigrationRunner
{
    private const long MigrationAdvisoryLockKey = 7_401_922_001L;

    public static IReadOnlyList<EmbeddedSqlMigration> LoadEmbeddedMigrations(Assembly? assembly = null)
    {
        var target = assembly ?? typeof(SqlMigrationRunner).Assembly;
        var names = target.GetManifestResourceNames()
            .Where(n => n.EndsWith(".sql", StringComparison.OrdinalIgnoreCase))
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        var migrations = new List<EmbeddedSqlMigration>(names.Length);
        foreach (var name in names)
        {
            using var stream = target.GetManifestResourceStream(name)
                ?? throw new InvalidOperationException($"Missing embedded migration stream: {name}");
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var sql = reader.ReadToEnd();
            var id = ExtractMigrationId(name);
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sql)));
            migrations.Add(new EmbeddedSqlMigration(id, sql, hash));
        }

        return migrations;
    }

    public async Task<IReadOnlyList<string>> ApplyAsync(
        PostgresConnectionFactory connectionFactory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connectionFactory);

        var migrations = LoadEmbeddedMigrations();
        var applied = new List<string>();

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);

        await using (var lockCmd = new NpgsqlCommand("SELECT pg_advisory_lock(@key);", conn))
        {
            lockCmd.Parameters.AddWithValue("key", MigrationAdvisoryLockKey);
            await lockCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        try
        {
            const string createHistorySql = """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    migration_id TEXT PRIMARY KEY,
                    sha256       TEXT NOT NULL,
                    applied_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """;
            await using (var initCmd = new NpgsqlCommand(createHistorySql, conn))
            {
                await initCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            var existing = new Dictionary<string, string>(StringComparer.Ordinal);
            await using (var queryCmd = new NpgsqlCommand("SELECT migration_id, sha256 FROM schema_migrations;", conn))
            await using (var reader = await queryCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
            {
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    existing[reader.GetString(0)] = reader.GetString(1);
                }
            }

            foreach (var migration in migrations)
            {
                if (existing.TryGetValue(migration.Id, out var existingHash))
                {
                    if (!string.Equals(existingHash, migration.Sha256, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException(
                            $"Migration '{migration.Id}' checksum mismatch. Stored={existingHash}, Embedded={migration.Sha256}.");
                    }
                    continue;
                }

                await using var tx = await conn.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await using (var applyCmd = new NpgsqlCommand(migration.Sql, conn, tx))
                    {
                        await applyCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    }

                    await using (var recordCmd = new NpgsqlCommand(
                        "INSERT INTO schema_migrations (migration_id, sha256) VALUES (@id, @hash);", conn, tx))
                    {
                        recordCmd.Parameters.AddWithValue("id", migration.Id);
                        recordCmd.Parameters.AddWithValue("hash", migration.Sha256);
                        await recordCmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                    }

                    await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
                    applied.Add(migration.Id);
                }
                catch
                {
                    await tx.RollbackAsync(cancellationToken).ConfigureAwait(false);
                    throw;
                }
            }
        }
        finally
        {
            await using var unlockCmd = new NpgsqlCommand("SELECT pg_advisory_unlock(@key);", conn);
            unlockCmd.Parameters.AddWithValue("key", MigrationAdvisoryLockKey);
            await unlockCmd.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
        }

        return applied;
    }

    private static string ExtractMigrationId(string resourceName)
    {
        const string marker = ".Migrations.";
        var idx = resourceName.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        return idx >= 0 ? resourceName[(idx + marker.Length)..] : resourceName;
    }
}
