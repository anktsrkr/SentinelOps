using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using A2A;
using Npgsql;
using NpgsqlTypes;

namespace SentinelOps.Storage;

/// <summary>
/// Durable PostgreSQL implementation of the 4-method A2A v1 <see cref="ITaskStore"/> interface.
/// </summary>
public sealed class PostgresA2ATaskStore(PostgresConnectionFactory connectionFactory) : ITaskStore
{
    public async Task<AgentTask?> GetTaskAsync(string taskId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskId);

        const string sql = "SELECT task_json::text FROM a2a_tasks WHERE task_id = @task_id;";
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);

        var raw = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
        return raw is null ? null : JsonSerializer.Deserialize<AgentTask>(raw, A2AJsonUtilities.DefaultOptions);
    }

    public async Task SaveTaskAsync(string taskId, AgentTask task, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskId);
        ArgumentNullException.ThrowIfNull(task);

        var json = JsonSerializer.Serialize(task, A2AJsonUtilities.DefaultOptions);
        const string sql = """
            INSERT INTO a2a_tasks (
                task_id, context_id, status_state, status_timestamp, task_json, updated_at
            ) VALUES (
                @task_id, @context_id, @status_state, @status_timestamp, @task_json, NOW()
            )
            ON CONFLICT (task_id) DO UPDATE SET
                context_id = EXCLUDED.context_id,
                status_state = EXCLUDED.status_state,
                status_timestamp = EXCLUDED.status_timestamp,
                task_json = EXCLUDED.task_json,
                updated_at = NOW();
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);
        cmd.Parameters.AddWithValue("context_id", task.ContextId);
        cmd.Parameters.AddWithValue("status_state", task.Status.State.ToString());
        cmd.Parameters.AddWithValue("status_timestamp", (object?)task.Status.Timestamp ?? DBNull.Value);
        cmd.Parameters.Add(new NpgsqlParameter("task_json", NpgsqlDbType.Jsonb) { Value = json });

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteTaskAsync(string taskId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskId);

        const string sql = "DELETE FROM a2a_tasks WHERE task_id = @task_id;";
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<ListTasksResponse> ListTasksAsync(ListTasksRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var pageSize = request.PageSize ?? 50;
        if (pageSize <= 0)
        {
            pageSize = 50;
        }
        pageSize = Math.Min(pageSize, 100);

        var startIndex = 0;
        if (!string.IsNullOrEmpty(request.PageToken))
        {
            if (!int.TryParse(request.PageToken, NumberStyles.None, CultureInfo.InvariantCulture, out startIndex) || startIndex < 0)
            {
                throw new A2AException($"Invalid pageToken: {request.PageToken}", A2AErrorCode.InvalidParams);
            }
        }

        var conditions = new List<string>();
        var parameters = new List<NpgsqlParameter>();

        if (!string.IsNullOrEmpty(request.ContextId))
        {
            conditions.Add("context_id = @context_id");
            parameters.Add(new NpgsqlParameter("context_id", request.ContextId));
        }

        if (request.Status is { } statusFilter)
        {
            conditions.Add("status_state = @status_state");
            parameters.Add(new NpgsqlParameter("status_state", statusFilter.ToString()));
        }

        if (request.StatusTimestampAfter is { } after)
        {
            conditions.Add("status_timestamp > @status_after");
            parameters.Add(new NpgsqlParameter("status_after", after));
        }

        var whereClause = conditions.Count > 0 ? $"WHERE {string.Join(" AND ", conditions)}" : string.Empty;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);

        int totalSize;
        await using (var countCmd = new NpgsqlCommand($"SELECT COUNT(*)::int FROM a2a_tasks {whereClause};", conn))
        {
            foreach (var p in parameters)
            {
                countCmd.Parameters.Add(p.Clone());
            }
            totalSize = Convert.ToInt32(await countCmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }

        var tasks = new List<AgentTask>();
        var selectSql = $"""
            SELECT task_json::text
            FROM a2a_tasks
            {whereClause}
            ORDER BY COALESCE(status_timestamp, '1970-01-01T00:00:00Z'::timestamptz) DESC, task_id ASC
            OFFSET @offset LIMIT @limit;
            """;

        await using (var selectCmd = new NpgsqlCommand(selectSql, conn))
        {
            foreach (var p in parameters)
            {
                selectCmd.Parameters.Add(p.Clone());
            }
            selectCmd.Parameters.AddWithValue("offset", startIndex);
            selectCmd.Parameters.AddWithValue("limit", pageSize);

            await using var reader = await selectCmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                var task = JsonSerializer.Deserialize<AgentTask>(reader.GetString(0), A2AJsonUtilities.DefaultOptions);
                if (task is null)
                {
                    continue;
                }

                if (request.HistoryLength is { } historyLength)
                {
                    if (historyLength == 0)
                    {
                        task.History = null;
                    }
                    else if (task.History is { Count: > 0 })
                    {
                        task.History = task.History.Skip(Math.Max(0, task.History.Count - historyLength)).ToList();
                    }
                }

                if (request.IncludeArtifacts is not true)
                {
                    task.Artifacts = null;
                }

                tasks.Add(task);
            }
        }

        var nextIndex = startIndex + tasks.Count;
        return new ListTasksResponse
        {
            Tasks = tasks,
            PageSize = tasks.Count,
            TotalSize = totalSize,
            NextPageToken = nextIndex < totalSize ? nextIndex.ToString(CultureInfo.InvariantCulture) : string.Empty
        };
    }
}

/// <summary>
/// AES-256-GCM envelope helper used to encrypt secret-bearing <see cref="TaskPushNotificationConfig"/>
/// payloads at rest in <c>a2a_push_configs</c>.
/// </summary>
public interface IPushConfigCipher
{
    string Encrypt(string plaintext);
    string Decrypt(string ciphertext);
}

public sealed class AesGcmPushConfigCipher : IPushConfigCipher
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly byte[] _key;

    public AesGcmPushConfigCipher(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32)
        {
            throw new ArgumentException("AES-256-GCM key must be exactly 32 bytes.", nameof(key));
        }
        _key = (byte[])key.Clone();
    }

    public string Encrypt(string plaintext)
    {
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipherBytes = new byte[plainBytes.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, plainBytes, cipherBytes, tag);

        var combined = new byte[NonceSize + TagSize + cipherBytes.Length];
        Buffer.BlockCopy(nonce, 0, combined, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, combined, NonceSize, TagSize);
        Buffer.BlockCopy(cipherBytes, 0, combined, NonceSize + TagSize, cipherBytes.Length);
        return Convert.ToBase64String(combined);
    }

    public string Decrypt(string ciphertext)
    {
        var combined = Convert.FromBase64String(ciphertext);
        if (combined.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Ciphertext payload is truncated.");
        }

        var nonce = combined.AsSpan(0, NonceSize);
        var tag = combined.AsSpan(NonceSize, TagSize);
        var cipherBytes = combined.AsSpan(NonceSize + TagSize);
        var plainBytes = new byte[cipherBytes.Length];

        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(nonce, cipherBytes, tag, plainBytes);
        return Encoding.UTF8.GetString(plainBytes);
    }
}

/// <summary>
/// Durable PostgreSQL implementation of A2A v1 <see cref="IPushNotificationStore"/> with AES-256-GCM encryption at rest.
/// </summary>
public sealed class PostgresPushNotificationStore(
    PostgresConnectionFactory connectionFactory,
    IPushConfigCipher cipher) : IPushNotificationStore
{
    public async Task<PushNotificationConfigSnapshot> SaveAsync(
        TaskPushNotificationConfig config,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(config);
        ValidateIdentifier(config.TaskId, "taskId");
        ValidateIdentifier(config.Id, "configId");

        var version = Guid.NewGuid().ToString("N");
        var serialized = JsonSerializer.Serialize(config, A2AJsonUtilities.DefaultOptions);
        var ciphertext = cipher.Encrypt(serialized);

        const string sql = """
            INSERT INTO a2a_push_configs (task_id, config_id, version, tenant, config_ciphertext)
            VALUES (@task_id, @config_id, @version, @tenant, @ciphertext)
            ON CONFLICT (task_id, config_id) DO NOTHING;
            """;

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", config.TaskId!);
        cmd.Parameters.AddWithValue("config_id", config.Id!);
        cmd.Parameters.AddWithValue("version", version);
        cmd.Parameters.AddWithValue("tenant", (object?)config.Tenant ?? DBNull.Value);
        cmd.Parameters.AddWithValue("ciphertext", ciphertext);

        if (await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 0)
        {
            throw new A2AException("Push configuration ID already exists.", A2AErrorCode.InvalidParams);
        }

        return new PushNotificationConfigSnapshot(config, version);
    }

    public async Task<PushNotificationConfigSnapshot?> GetAsync(
        string taskId,
        string configId,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(taskId, "taskId");
        ValidateIdentifier(configId, "configId");

        const string sql = "SELECT version, config_ciphertext FROM a2a_push_configs WHERE task_id = @task_id AND config_id = @config_id;";
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);
        cmd.Parameters.AddWithValue("config_id", configId);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var config = DecryptConfig(reader.GetString(1));
        return new PushNotificationConfigSnapshot(config, reader.GetString(0));
    }

    public async Task<IReadOnlyList<PushNotificationConfigSnapshot>> GetAllAsync(
        string taskId,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(taskId, "taskId");

        const string sql = "SELECT version, config_ciphertext FROM a2a_push_configs WHERE task_id = @task_id ORDER BY config_id ASC;";
        var results = new List<PushNotificationConfigSnapshot>();

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new PushNotificationConfigSnapshot(DecryptConfig(reader.GetString(1)), reader.GetString(0)));
        }

        return results;
    }

    public async Task<ListTaskPushNotificationConfigsResponse> ListAsync(
        ListTaskPushNotificationConfigsRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateIdentifier(request.TaskId, "taskId");

        var pageSize = request.PageSize.GetValueOrDefault(50);
        if (pageSize < 0)
        {
            throw new A2AException("Page size must be non-negative.", A2AErrorCode.InvalidParams);
        }
        pageSize = Math.Min(pageSize == 0 ? 50 : pageSize, 100);

        var offset = 0;
        if (!string.IsNullOrEmpty(request.PageToken))
        {
            if (!int.TryParse(request.PageToken, NumberStyles.None, CultureInfo.InvariantCulture, out offset) || offset < 0)
            {
                throw new A2AException("Invalid push configuration cursor.", A2AErrorCode.InvalidParams);
            }
        }

        const string sql = """
            SELECT config_ciphertext
            FROM a2a_push_configs
            WHERE task_id = @task_id
            ORDER BY config_id ASC
            OFFSET @offset LIMIT @limit;
            """;

        var configs = new List<TaskPushNotificationConfig>();
        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", request.TaskId);
        cmd.Parameters.AddWithValue("offset", offset);
        cmd.Parameters.AddWithValue("limit", pageSize + 1);

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            configs.Add(DecryptConfig(reader.GetString(0)));
        }

        var hasMore = configs.Count > pageSize;
        if (hasMore)
        {
            configs.RemoveAt(configs.Count - 1);
        }

        return new ListTaskPushNotificationConfigsResponse
        {
            Configs = configs,
            NextPageToken = hasMore ? (offset + pageSize).ToString(CultureInfo.InvariantCulture) : string.Empty
        };
    }

    public async Task DeleteAsync(
        string taskId,
        string configId,
        string? version = null,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(taskId, "taskId");
        ValidateIdentifier(configId, "configId");

        var sql = version is null
            ? "DELETE FROM a2a_push_configs WHERE task_id = @task_id AND config_id = @config_id;"
            : "DELETE FROM a2a_push_configs WHERE task_id = @task_id AND config_id = @config_id AND version = @version;";

        await using var conn = await connectionFactory.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("task_id", taskId);
        cmd.Parameters.AddWithValue("config_id", configId);
        if (version is not null)
        {
            cmd.Parameters.AddWithValue("version", version);
        }

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private TaskPushNotificationConfig DecryptConfig(string ciphertext)
    {
        var json = cipher.Decrypt(ciphertext);
        return JsonSerializer.Deserialize<TaskPushNotificationConfig>(json, A2AJsonUtilities.DefaultOptions)
            ?? throw new InvalidOperationException("Decrypted push notification config was null.");
    }

    private static void ValidateIdentifier(string? value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl))
        {
            throw new A2AException($"Invalid push configuration {name}.", A2AErrorCode.InvalidParams);
        }
    }
}
