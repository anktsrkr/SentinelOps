using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelOps.Contracts;
using SentinelOps.ServiceDefaults;
using SentinelOps.Storage;
using Xunit;

namespace SentinelOps.Storage.Tests;

public sealed class StorageTests
{
    [Fact]
    public void EmbeddedMigrationsContainAllRequiredTablesAndAppendOnlyTrigger()
    {
        var migrations = SqlMigrationRunner.LoadEmbeddedMigrations();
        Assert.NotEmpty(migrations);
        var sql = string.Join("\n", migrations.Select(m => m.Sql));

        string[] requiredTables =
        [
            "incidents",
            "workflow_checkpoints",
            "a2a_tasks",
            "a2a_push_configs",
            "approval_requests",
            "policy_audit_log",
            "outbox_events",
            "idempotency_keys",
            "demo_orders",
            "feature_flags",
            "deployment_history"
        ];

        foreach (var table in requiredTables)
        {
            Assert.Contains($"CREATE TABLE IF NOT EXISTS {table}", sql, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("trg_policy_audit_log_append_only", sql, StringComparison.Ordinal);
        Assert.All(migrations, m => Assert.Equal(64, m.Sha256.Length));
    }

    [Fact]
    public void PostgresConnectionStringParserHandlesNeonUri()
    {
        var npgsql = PostgresConnectionStringParser.ToNpgsqlConnectionString(
            "postgresql://neondb_owner:pw123@ep-test.neon.tech/neondb?sslmode=require&channel_binding=require");
        Assert.Contains("Host=ep-test.neon.tech", npgsql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SSL Mode=Require", npgsql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UpstashDedupeLockAndBudgetWorkOverMockedRestHttp()
    {
        var seenCommands = new List<string[]>();
        var handler = new StubHttpMessageHandler(async req =>
        {
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
            Assert.Equal("test-token", req.Headers.Authorization?.Parameter);

            var body = await req.Content!.ReadAsStringAsync();
            var cmd = JsonSerializer.Deserialize<JsonElement[]>(body)!
                .Select(e => e.ToString())
                .ToArray();
            seenCommands.Add(cmd);

            string json = cmd[0] switch
            {
                "SET" when seenCommands.Count(c => c[0] == "SET" && c[1] == cmd[1]) == 1 => """{"result":"OK"}""",
                "SET" => """{"result":null}""",
                "EVAL" => """{"result":1}""",
                "INCRBY" when seenCommands.Count(c => c[0] == "INCRBY") == 1 => """{"result":500}""",
                "INCRBY" => """{"result":1500}""",
                "EXPIRE" => """{"result":1}""",
                _ => """{"result":"OK"}"""
            };

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var client = new UpstashRedisClient(http, new UpstashRedisOptions("https://fake.upstash.io", "test-token"));

        var dedupe = new UpstashDedupeStore(client);
        Assert.True(await dedupe.TryClaimAsync("fp-1", TimeSpan.FromMinutes(30)));
        Assert.False(await dedupe.TryClaimAsync("fp-1", TimeSpan.FromMinutes(30)));

        var distLock = new UpstashDistributedLock(client);
        await using (var handle = await distLock.TryAcquireAsync("INC-1", TimeSpan.FromSeconds(30)))
        {
            Assert.NotNull(handle);
            var second = await distLock.TryAcquireAsync("INC-1", TimeSpan.FromSeconds(30));
            Assert.Null(second);
        }

        Assert.Contains(seenCommands, c => c[0] == "EVAL" && c[1].Contains("DEL", StringComparison.Ordinal));

        var budget = new UpstashTokenBudgetStore(client);
        var first = await budget.ConsumeAsync("INC-1", 500, cap: 1000);
        Assert.True(first.Allowed);
        Assert.Equal(500, first.TotalUsed);

        var secondBudget = await budget.ConsumeAsync("INC-1", 1000, cap: 1000);
        Assert.False(secondBudget.Allowed);
        Assert.Equal(1500, secondBudget.TotalUsed);
    }

    [Fact]
    public void AesGcmPushConfigCipherRoundtripsAndRejectsTampering()
    {
        var cipher = new AesGcmPushConfigCipher(RandomNumberGenerator.GetBytes(32));
        const string payload = """{"url":"https://example.com/hook","token":"secret-tok"}""";

        var encrypted = cipher.Encrypt(payload);
        Assert.NotEqual(payload, encrypted);
        Assert.Equal(payload, cipher.Decrypt(encrypted));

        var raw = Convert.FromBase64String(encrypted);
        raw[^1] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(Convert.ToBase64String(raw)));
    }

    [Fact]
    public async Task InProcessEventBusDeliversEventsToSubscribers()
    {
        var bus = new InProcessIncidentEventBus();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var evt = new SseEvent(
            EventId: "evt-1",
            IncidentId: "INC-1",
            Type: ContractValues.SseEventType.AlertReceived,
            Stage: IncidentStatus.AlertReceived,
            Payload: new Dictionary<string, JsonElement>(),
            Timestamp: DateTimeOffset.UtcNow);

        var readerTask = Task.Run(async () =>
        {
            await foreach (var item in bus.SubscribeAsync(cts.Token))
            {
                return item;
            }
            return null;
        }, cts.Token);

        await Task.Delay(50, cts.Token);
        await bus.PublishAsync(evt, cts.Token);

        var received = await readerTask;
        Assert.NotNull(received);
        Assert.Equal("evt-1", received!.EventId);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }
}
