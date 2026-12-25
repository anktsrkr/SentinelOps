using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using SentinelOps.A2A.Hosting;
using SentinelOps.Contracts;
using SentinelOps.ServiceDefaults;
using SentinelOps.Skills;
using SentinelOps.Storage;

namespace SentinelOps.Host.Agents;

public static class AgentsHostExtensions
{
    public const string ServiceName = "sentinelops-agents";

    public static WebApplicationBuilder AddAgentsHostServices(
        this WebApplicationBuilder builder,
        IChatClient? chatClientOverride = null,
        Func<HttpMessageHandler>? primaryHandlerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddSentinelOpsDefaults(ServiceName);

        var options = new AgentsHostOptions(builder.Configuration);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<AgentsAuthState>();
        builder.Services.AddSingleton<AgentCardCatalog>();
        builder.Services.AddSingleton<ITaskOwnershipRegistry, InMemoryTaskOwnershipRegistry>();

        RegisterHttpClient(builder.Services, McpToolGateway.HttpClientName, options.HttpTimeout, primaryHandlerFactory);
        RegisterHttpClient(builder.Services, OpenAiCompatChatClient.HttpClientName, options.LlmTimeout, primaryHandlerFactory);
        RegisterHttpClient(builder.Services, "upstash-redis", TimeSpan.FromSeconds(10), primaryHandlerFactory);

        if (options.IsRedisConfigured)
        {
            builder.Services.AddSingleton(sp =>
            {
                var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("upstash-redis");
                return new UpstashRedisClient(client, new UpstashRedisOptions(options.UpstashRedisRestUrl!, options.UpstashRedisRestToken!));
            });
            builder.Services.AddSingleton(sp => new UpstashEventLog(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton(sp => new UpstashDedupeStore(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton(sp => new UpstashTokenBudgetStore(sp.GetRequiredService<UpstashRedisClient>()));
            builder.Services.AddSingleton<IIncidentEventBus>(sp =>
                new CompositeIncidentEventBus(new InProcessIncidentEventBus(), sp.GetRequiredService<UpstashEventLog>()));
        }
        else
        {
            builder.Services.AddSingleton<IIncidentEventBus, InProcessIncidentEventBus>();
        }

        if (options.IsPostgresConfigured)
        {
            builder.Services.AddSingleton(_ => new PostgresConnectionFactory(options.NeonDatabaseUrl!));
            builder.Services.AddSingleton(sp => new IncidentRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
            builder.Services.AddSingleton(sp => new ApprovalRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
            builder.Services.AddSingleton(sp => new PolicyAuditRepository(sp.GetRequiredService<PostgresConnectionFactory>()));
        }

        if (chatClientOverride is not null)
        {
            builder.Services.AddSingleton(chatClientOverride);
        }
        else if (options.IsLlmConfigured)
        {
            builder.Services.AddSingleton<IChatClient, OpenAiCompatChatClient>();
        }

        builder.Services.AddSingleton<McpToolGateway>();
        builder.Services.AddSingleton(sp => new IncidentOrchestrator(
            sp.GetRequiredService<AgentsHostOptions>(),
            sp.GetRequiredService<McpToolGateway>(),
            sp.GetRequiredService<AgentCardCatalog>(),
            sp.GetRequiredService<IIncidentEventBus>(),
            sp.GetRequiredService<ILogger<IncidentOrchestrator>>(),
            sp.GetService<IChatClient>(),
            sp.GetService<IncidentRepository>(),
            sp.GetService<ApprovalRepository>(),
            sp.GetService<PolicyAuditRepository>(),
            sp.GetService<UpstashDedupeStore>(),
            sp.GetService<UpstashTokenBudgetStore>()));

        return builder;
    }

    public static WebApplication MapAgentsHostEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseMiddleware<AgentsEs256AuthMiddleware>();
        app.MapSentinelOpsHealthEndpoints(includeDb: false, includeRedis: true, mapRootEndpoint: false);

        app.MapGet("/", (AgentsHostOptions options, AgentsAuthState authState, AgentCardCatalog catalog) =>
        {
            var skillCount = Directory.Exists(options.SkillsDirectory)
                ? Directory.EnumerateFiles(options.SkillsDirectory, "SKILL.md", SearchOption.AllDirectories).Count()
                : 0;

            return Results.Ok(new
            {
                service = ServiceName,
                status = "ok",
                authConfigured = authState.IsInboundConfigured,
                signingConfigured = authState.IsSigningConfigured,
                signingError = authState.SigningError,
                llmConfigured = options.IsLlmConfigured,
                model = options.OpenAiModel,
                maxTokens = options.OpenAiMaxTokens,
                mcpBaseUrl = options.McpBaseUrl,
                redisConfigured = options.IsRedisConfigured,
                postgresConfigured = options.IsPostgresConfigured,
                skillsLoaded = skillCount,
                agents = catalog.GetStatuses(options).Select(a => new
                {
                    a.AgentId,
                    a.EndpointUrl,
                    a.SignatureAlg,
                    a.KeyId,
                    a.Verified
                })
            });
        });

        app.MapGet("/agents", (AgentsHostOptions options, AgentCardCatalog catalog) =>
            Results.Ok(catalog.GetStatuses(options)));

        app.MapGet("/a2a/{agentKey}/.well-known/agent-card.json", (string agentKey, AgentCardCatalog catalog) =>
            catalog.TryGetCard(agentKey, out var card)
                ? Results.Json(card, global::A2A.A2AJsonUtilities.DefaultOptions)
                : Results.NotFound(new { error = $"Unknown agent '{agentKey}'." }));

        app.MapPost("/a2a/{agentKey}", async (
            string agentKey,
            HttpContext httpContext,
            AgentCardCatalog catalog,
            ITaskOwnershipRegistry ownership,
            CancellationToken ct) =>
        {
            if (!catalog.TryGetDefinition(agentKey, out var definition))
            {
                return Results.NotFound(new { error = $"Unknown agent '{agentKey}'." });
            }

            var auth = new PrincipalTaskAuthorization(httpContext.User, ownership);
            if (!auth.IsAuthenticated)
            {
                return Results.Unauthorized();
            }

            string? rpcId = null;
            try
            {
                using var doc = await JsonDocument.ParseAsync(httpContext.Request.Body, cancellationToken: ct).ConfigureAwait(false);
                if (doc.RootElement.TryGetProperty("id", out var idProp))
                {
                    rpcId = idProp.ToString();
                }
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Invalid JSON-RPC payload." });
            }

            var taskId = $"task-{Guid.NewGuid():N}"[..16];
            await auth.OnTaskCreatedAsync(taskId, ct).ConfigureAwait(false);
            catalog.RecordTask(definition.AgentId, "completed");

            return Results.Ok(new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = rpcId,
                ["result"] = new JsonObject
                {
                    ["taskId"] = taskId,
                    ["agentId"] = definition.AgentId,
                    ["status"] = "completed",
                    ["schemaVersion"] = ContractValues.CurrentSchemaVersion
                }
            });
        });

        app.MapPost("/orchestrator/incidents/run", async (
            RunIncidentRequest request,
            IncidentOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var result = await orchestrator.RunAlertAsync(request.Incident, ct).ConfigureAwait(false);
            return Results.Ok(result);
        });

        app.MapPost("/orchestrator/incidents/resume", async (
            ResumeIncidentRequest request,
            IncidentOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var result = await orchestrator.ResumeAfterApprovalAsync(request.Incident, request.Decision, ct).ConfigureAwait(false);
            if (!result.Accepted && result.Error?.Contains("mismatch", StringComparison.OrdinalIgnoreCase) == true)
            {
                return Results.Conflict(result);
            }
            return Results.Ok(result);
        });

        return app;
    }

    private static void RegisterHttpClient(
        IServiceCollection services,
        string name,
        TimeSpan timeout,
        Func<HttpMessageHandler>? primaryHandlerFactory)
    {
        var httpBuilder = services.AddHttpClient(name, client => client.Timeout = timeout);
        if (primaryHandlerFactory is not null)
        {
            httpBuilder.ConfigurePrimaryHttpMessageHandler(primaryHandlerFactory);
        }
    }
}
